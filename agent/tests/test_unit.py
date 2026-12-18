"""Tests unitaires hors réseau : cryptographie, anonymisation et STIX."""
import json
import os

import pytest
from cryptography.exceptions import InvalidTag

from ctiagent import crypto
from ctiagent.stix_utils import IOC, build_bundle, bundle_to_bytes, iocs_from_bundle, sanitize, to_wazuh_cdb


# ------------------------------------------------------------------ crypto

def test_package_roundtrip_and_tamper_detection():
    key = crypto.new_package_key()
    pkg = crypto.encrypt_package(b"secret CTI", key)
    h = crypto.sha256(pkg)
    crypto.verify_package(pkg, h)
    assert crypto.decrypt_package(pkg, key) == b"secret CTI"

    tampered = bytearray(pkg)
    tampered[-1] ^= 0x01
    with pytest.raises(crypto.IntegrityError):
        crypto.verify_package(bytes(tampered), h)
    with pytest.raises(InvalidTag):
        crypto.decrypt_package(bytes(tampered), key)


def test_package_is_randomized():
    key = crypto.new_package_key()
    assert crypto.encrypt_package(b"x", key) != crypto.encrypt_package(b"x", key)


def test_ecies_only_recipient_can_open():
    alice, bob = crypto.generate_encryption_key(), crypto.generate_encryption_key()
    secret = os.urandom(32)
    env = crypto.ecies_encrypt(crypto.public_key_bytes(alice), secret)
    assert len(env) <= 512  # limite du contrat AccessManager
    assert crypto.ecies_decrypt(alice, env) == secret
    with pytest.raises(InvalidTag):
        crypto.ecies_decrypt(bob, env)


def test_public_key_format_matches_contract():
    pub = crypto.public_key_bytes(crypto.generate_encryption_key())
    assert len(pub) == 65 and pub[0] == 0x04


def test_dedup_key_is_order_independent_and_keyed():
    k1, k2 = os.urandom(32), os.urandom(32)
    a = crypto.dedup_key(k1, ["ipv4:1.2.3.4", "domain:evil.com"])
    assert a == crypto.dedup_key(k1, ["domain:evil.com", "ipv4:1.2.3.4"])
    assert a != crypto.dedup_key(k2, ["ipv4:1.2.3.4", "domain:evil.com"])


# ------------------------------------------------------------------ anonymisation

def test_sanitize_removes_internal_invalid_and_duplicates():
    res = sanitize([
        IOC("ipv4", "185.220.101.4"),
        IOC("ipv4", "10.0.0.12"),           # réseau interne
        IOC("ipv4", "127.0.0.1"),           # boucle locale
        IOC("domain", "EVIL-Login.com."),   # normalisé
        IOC("domain", "evil-login.com"),    # doublon après normalisation
        IOC("domain", "fileserver.corp"),   # domaine interne
        IOC("sha256", "zz"),                # invalide
        IOC("url", "http://evil-login.com/a"),
    ])
    assert [(i.type, i.value) for i in res.kept] == [
        ("ipv4", "185.220.101.4"), ("domain", "evil-login.com"), ("url", "http://evil-login.com/a")
    ]
    assert len(res.removed) == 5


# ------------------------------------------------------------------ STIX

def test_bundle_roundtrip_and_exports():
    iocs = [
        IOC("ipv4", "185.220.101.4", "serveur C2"),
        IOC("domain", "evil-login.com"),
        IOC("url", "http://evil-login.com/it's"),
        IOC("sha256", "a" * 64),
    ]
    bundle = build_bundle(iocs, producer_name="Banque", tlp="AMBER", title="Campagne de phishing")
    data = json.loads(bundle_to_bytes(bundle))
    types = {o["type"] for o in data["objects"]}
    assert {"identity", "report", "indicator", "marking-definition"} <= types
    back = iocs_from_bundle(data)
    assert [(i.type, i.value) for i in back] == [(i.type, i.value) for i in iocs]
    cdb = to_wazuh_cdb(back, "cti-chain-1")
    assert "185.220.101.4:cti-chain-1-ipv4" in cdb and "http://" not in cdb


def test_urlhaus_requires_auth_key():
    import pytest
    from ctiagent.sources import FeedError, from_feed

    with pytest.raises(FeedError, match="CTI_ABUSECH_KEY"):
        from_feed("urlhaus", auth_key=None)


def test_urlhaus_csv_parsing():
    from ctiagent.sources import parse_urlhaus_csv

    sample = (
        "################################################################\n"
        "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #\n"
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
        '"3401","2026-12-16 18:00:01","http://198.51.100.7/bins/x86","online","2026-12-16 18:00:01",'
        '"malware_download","elf,mirai","https://urlhaus.abuse.ch/url/3401/","r1"\n'
        '"3400","2026-12-16 17:59:12","https://dl.example-bad.com/a,b.exe","offline","","malware_download",'
        '"exe","https://urlhaus.abuse.ch/url/3400/","r2"\n'
    )
    assert parse_urlhaus_csv(sample, 10) == ["http://198.51.100.7/bins/x86", "https://dl.example-bad.com/a,b.exe"]
    assert parse_urlhaus_csv(sample, 1) == ["http://198.51.100.7/bins/x86"]


def test_membership_dossier_hash_and_signature():
    from eth_account import Account

    from ctiagent import membership

    acct = Account.create()
    org_id = membership.new_org_id()
    d = membership.make_dossier(name="Acme SA", contact="soc@acme.example", account=acct.address,
                                org_id=org_id, enc_pub_key=b"\x04" + bytes(64), agent_url="http://127.0.0.1:8106")
    h = membership.dossier_hash(d)
    assert h == membership.dossier_hash(dict(reversed(list(d.items()))))  # indépendant de l'ordre des champs
    assert "Acme" not in d["orgId"]  # identifiant opaque

    sig = membership.sign_dossier(d, "0x" + acct.key.hex().removeprefix("0x"))
    assert membership.signer_of(d, sig) == acct.address

    forged = {**d, "name": "Autre SA"}
    assert membership.dossier_hash(forged) != h
    assert membership.signer_of(forged, sig) != acct.address


def test_users_sessions_and_profiles(tmp_path):
    import pytest

    from ctiagent.auth import MAX_FAILURES, LoginLocked, UserStore, can

    store = UserStore(tmp_path)
    with pytest.raises(ValueError):
        store.add("alice", "analyste", "court")
    store.add("alice", "analyste", "mot-de-passe-long")
    assert "mot-de-passe-long" not in (tmp_path / "users.json").read_text(encoding="utf-8")

    assert store.login("alice", "mauvais") is None
    token, session = store.login("alice", "mot-de-passe-long")
    assert store.session(token).profile == "analyste"
    assert can("analyste", "publish") and not can("analyste", "access")
    assert can("lecteur", "read") and not can("lecteur", "publish")
    assert can("responsable", "membership")

    # changer le profil ferme la session, même depuis un autre processus (fichier relu)
    UserStore(tmp_path).add("alice", "lecteur", "mot-de-passe-long")
    assert store.session(token) is None
    store.logout(token)

    for _ in range(MAX_FAILURES):
        store.login("alice", "mauvais")
    with pytest.raises(LoginLocked):
        store.login("alice", "mot-de-passe-long")


# ------------------------------------------------------------------ MISP (sans réseau)

def _misp_event(distribution=1):
    from pymisp import MISPEvent

    ev = MISPEvent()
    ev.info = "Campagne"
    ev.distribution = distribution
    return ev


def test_misp_event_keeps_only_shareable_attributes_and_strictest_tlp():
    from ctiagent.sources import parse_misp_event

    ev = _misp_event()
    ev.add_tag("tlp:green")
    ev.add_attribute("domain", "phish.example-bad.com", to_ids=True, distribution=5).add_tag("tlp:amber")
    ev.add_attribute("ip-dst", "198.51.100.7", to_ids=True, distribution=0).add_tag("tlp:red")  # interne
    ev.add_attribute("url", "http://contexte.example.com", to_ids=False)  # contexte, pas un IoC
    title, iocs, tlp = parse_misp_event(ev)
    assert title == "Campagne" and [i.value for i in iocs] == ["phish.example-bad.com"]
    assert tlp == "AMBER"  # le RED de l'attribut écarté ne compte pas


def test_misp_event_restricted_to_own_organisation_is_refused():
    from ctiagent.sources import MispError, parse_misp_event

    ev = _misp_event(distribution=0)
    ev.add_attribute("domain", "phish.example-bad.com", to_ids=True, distribution=5)
    with pytest.raises(MispError, match="limitée à votre organisation"):
        parse_misp_event(ev)
    with pytest.raises(MispError, match="aucun indicateur"):
        parse_misp_event(_misp_event())


def test_package_keys_are_shared_between_processes(tmp_path):
    """Deux processus de la même organisation : aucune clé perdue, et chacun voit celles de l'autre."""
    from ctiagent.service import Agent

    def agent():
        a = Agent.__new__(Agent)  # sans réseau : seul le stockage des clés est testé
        a._keys_file = tmp_path / "package_keys.json"
        a._keys = a._read_keys()
        return a

    first, second = agent(), agent()
    first._save_package_key(1, b"\x01" * 32)
    second._save_package_key(2, b"\x02" * 32)  # ne doit pas effacer la clé 1
    assert first._own_key(2) == "02" * 32       # relue sans redémarrer
    assert agent()._keys == {"1": "01" * 32, "2": "02" * 32}
    assert first._own_key(3) is None


def test_join_form_is_checked_before_anything_is_created(tmp_path, monkeypatch):
    """Nom déjà pris, champs invalides ou coordinateur absent : aucun compte n'est créé."""
    import json

    from fastapi.testclient import TestClient

    from ctiagent import joining

    accounts = tmp_path / "accounts.json"
    accounts.write_text(json.dumps([
        {"role": r, "name": n, "address": "0x" + "0" * 40, "privateKey": "0x" + "1" * 64}
        for r, n in (("admin", "Coordinateur"), ("hospital", "Hôpital"))]), encoding="utf-8")
    (tmp_path / "consortium.key").write_text("00" * 32)
    monkeypatch.setenv("CTI_ACCOUNTS", str(accounts))
    monkeypatch.setenv("CTI_CONSORTIUM_KEY_FILE", str(tmp_path / "consortium.key"))
    monkeypatch.setenv("CTI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CTI_COORDINATOR_URL", "http://127.0.0.1:9")  # personne n'y répond
    monkeypatch.setattr(joining, "Users", lambda *a: pytest.fail("aucun compte ne doit être créé"))
    client = TestClient(joining.create_welcome_app(spawn=lambda role: pytest.fail("aucun agent à lancer")))
    ok = {"name": "Assurance Atlas", "contact": "soc@atlas.example", "login": "atlas.resp", "password": "x" * 12}

    assert client.post("/join", json=ok | {"name": "HOPITAL"}).status_code == 409
    assert client.post("/join", json=ok | {"name": "../x"}).status_code in (400, 503)
    assert client.post("/join", json=ok | {"contact": "pas un email"}).status_code == 422
    assert client.post("/join", json=ok | {"password": "court"}).status_code == 422
    assert client.post("/join", json=ok).status_code == 503
    assert joining.joined_roles() == []


def test_failed_join_leaves_the_name_available(tmp_path, monkeypatch):
    """Le dossier n'est pas arrivé : compte utilisateur retiré, clés conservées, nouvel essai possible."""
    from ctiagent import joining

    monkeypatch.setenv("CTI_DATA_DIR", str(tmp_path))
    folder = tmp_path / "atlas"
    folder.mkdir()
    for name in ("account.json", "dossier.json", "encryption_key.pem"):
        (folder / name).write_text(name)
    assert joining.joined_roles() == ["atlas"]
    joining._set_aside("atlas")
    assert joining.joined_roles() == []
    assert sorted(p.read_text() for p in folder.iterdir()) == ["account.json", "dossier.json", "encryption_key.pem"]


def test_votes_are_readable_by_active_members_only():
    """Le coordinateur ne donne le nom des candidates qu'à un membre actif, sur demande signée et récente."""
    import time

    from eth_account import Account

    from ctiagent import membership
    from ctiagent.service import Agent

    member, stranger = Account.create(), Account.create()
    class OfflineCoordinator(Agent):  # sans réseau
        dossiers = type("D", (), {"decisions": staticmethod(lambda: [])})()

    coord = OfflineCoordinator.__new__(OfflineCoordinator)
    coord._is_coord = True
    coord.participant = lambda a=None: {"status": "Active" if a == member.address else "Pending"}
    coord.chain = type("C", (), {"call": staticmethod(lambda *a: [])})()
    now = int(time.time())
    assert coord.ballots_for(now, membership.sign_votes_request(member.key, now)) == []
    for at, signature in [(now, membership.sign_votes_request(stranger.key, now)),
                          (now - 600, membership.sign_votes_request(member.key, now - 600)),
                          (now, membership.sign_votes_request(member.key, now - 1)), (now, "0x00")]:
        with pytest.raises(PermissionError):
            coord.ballots_for(at, signature)
