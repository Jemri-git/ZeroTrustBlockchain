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


def test_package_key_survives_a_stop_during_publication(tmp_path):
    """La clé est sur le disque avant l'envoi, puis rattachée à son numéro après un redémarrage."""
    from types import SimpleNamespace

    from ctiagent.chain import ChainError
    from ctiagent.service import Agent

    me, sent = "0xBanque", {}

    class FakeChain:
        c = {"registry": SimpleNamespace(functions=SimpleNamespace(
            submitIntel=lambda cid, h, *a: sent.update(hash=h)))}
        w3 = SimpleNamespace(eth=SimpleNamespace(get_block=lambda _: {"timestamp": 1_700_000_000}))
        error = KeyboardInterrupt  # arrêt brutal pendant l'attente de la confirmation
        producer = me

        def send(self, fn):
            raise self.error

        def intel(self, iid):
            return {"producer": self.producer, "cipherHash": "0x" + (sent["hash"] if iid == 1 else b"\x09" * 32).hex()}

    def agent():
        a = Agent.__new__(Agent)
        a.s = SimpleNamespace(address=me, name="Banque", consortium_key=b"k" * 32)
        a.chain, a.nodes = FakeChain(), SimpleNamespace(require=lambda: None)
        a.ipfs = SimpleNamespace(add=lambda data: sent.update(package=data) or "cid")
        a._keys_file = tmp_path / "package_keys.json"
        a._keys = a._read_keys()
        return a

    iocs = [IOC("domain", "evil-example-phish.com", "test")]
    with pytest.raises(KeyboardInterrupt):
        agent().publish(iocs, title="Coupure")

    other = agent()
    other.chain.producer = "0xAutre"  # un autre membre qui recopie l'empreinte n'obtient pas la clé
    assert other._own_key(1) is None

    back = agent()  # redémarrage
    assert back._own_key(2) is None
    key = back._own_key(1)
    assert b"evil-example-phish.com" in crypto.decrypt_package(sent["package"], bytes.fromhex(key))
    assert agent()._keys == {"1": key}  # rattachée, sans entrée provisoire restante

    refused = agent()  # refus du contrat (doublon) : aucune clé inutile ne reste
    refused.chain.error = ChainError
    with pytest.raises(ChainError):
        refused.publish(iocs, title="Doublon")
    assert agent()._keys == {"1": key}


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

    def sign(key, at):
        return membership.sign_request("lecture des votes d'adhésion", key, at)

    assert coord.ballots_for(now, sign(member.key, now)) == []
    for at, signature in [(now, sign(stranger.key, now)),
                          (now - 600, sign(member.key, now - 600)),
                          (now, sign(member.key, now - 1)), (now, "0x00")]:
        with pytest.raises(PermissionError):
            coord.ballots_for(at, signature)


# ------------------------------------------------------------------ nœuds des organisations

def _node_agent(tmp_path, account, members, role="atlas"):
    """Agent sans réseau : seuls le registre des nœuds et l'hébergement sont testés."""
    from types import SimpleNamespace

    from ctiagent.nodes import NodeManager, NodeRegistry
    from ctiagent.service import Agent

    data = tmp_path / role
    data.mkdir()
    a = Agent.__new__(Agent)
    a.s = SimpleNamespace(role=role, name=role, address=account.address, private_key=account.key, data_dir=data,
                          rpc_url="http://127.0.0.1:1", ipfs_url="http://127.0.0.1:2", port=8108, remote=False,
                          coordinator_url="http://100.64.0.7:8098", consortium_key=b"\x11" * 32, vault=None)
    a._is_coord = role == "admin"
    a.participant = lambda acc=None: {"status": "Active" if acc in members else "Pending"}
    a.names = lambda: {m: "Membre" for m in members}
    a.nodes, a.registry = NodeManager(a), NodeRegistry(a)
    return a


def _signed(account, purpose, at=None, **fields):
    import time

    from ctiagent import membership

    record = {"account": account.address, "at": at or int(time.time()), **fields}
    return record, membership.sign_request(purpose, account.key, record["at"], record)


def test_a_node_belongs_to_one_organisation_only(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from eth_account import Account

    from ctiagent import nodes

    admin, atlas, other, stranger = (Account.create() for _ in range(4))
    monkeypatch.setattr(nodes, "_founder_besu_ids", lambda: {"bank": "aa"})
    monkeypatch.setattr(nodes, "_founder_ipfs", lambda: {"bank": {"ID": "peerBank"}})
    monkeypatch.setattr(nodes, "load_accounts", lambda: [{"role": "bank", "address": "0xBank"}])
    coord = _node_agent(tmp_path, admin, {atlas.address, other.address}, role="admin")
    coord.ipfs = SimpleNamespace(verify=lambda peer, text, proof: proof == f"{peer}:{text}")

    def associate(who, besu, peer, proof=None, **kw):
        proof = proof or f"{peer}:{nodes.proof_text(who.address, besu)}"
        return coord.registry.associate(*_signed(who, "association de nœuds", mode="own", besuId=besu, peerId=peer,
                                                 ipfsProof=proof, **kw))

    associate(atlas, "bb", "peerAtlas")
    associate(atlas, "bb", "peerAtlas")                        # répéter sa propre association est permis
    for besu, peer in [("bb", "peerX"), ("cc", "peerAtlas"), ("aa", "peerX"), ("cc", "peerBank")]:
        with pytest.raises(ValueError, match="déjà associé"):
            associate(other, besu, peer)
    with pytest.raises(PermissionError, match="pas prouvé"):   # le nœud IPFS n'a pas signé pour cette organisation
        associate(other, "cc", "peerX", proof="fausse preuve")
    with pytest.raises(PermissionError, match="membres actifs"):
        associate(stranger, "cc", "peerX")
    with pytest.raises(PermissionError, match="expirée"):
        associate(other, "cc", "peerX", at=1)
    record, signature = _signed(other, "association de nœuds", mode="own", besuId="cc", peerId="peerX")
    with pytest.raises(PermissionError):                       # demande modifiée après signature
        coord.registry.associate({**record, "account": atlas.address}, signature)
    # En passant à un hébergement, l'organisation libère ses nœuds
    coord.registry.associate(*_signed(atlas, "association de nœuds", mode="hosted"))
    associate(other, "bb", "peerAtlas")


def test_hosting_needs_the_host_agreement(tmp_path):
    from eth_account import Account

    from ctiagent.nodes import NodeRequired

    host_key, guest, stranger = (Account.create() for _ in range(3))
    host = _node_agent(tmp_path, host_key, {guest.address}, role="bank")
    ask = lambda who, **kw: host.nodes.receive_request(  # noqa: E731
        *_signed(who, "demande d'hébergement", **{"host": host_key.address, **kw}))
    follow = lambda who: host.nodes.request_status(  # noqa: E731
        *_signed(who, "suivi d'hébergement", host=host_key.address))

    assert follow(guest) == {"status": "unknown"}
    assert ask(guest) == {"status": "pending"}
    assert follow(guest) == {"status": "pending"}              # aucune adresse avant l'accord
    with pytest.raises(PermissionError):
        ask(stranger)
    with pytest.raises(PermissionError, match="mal adressée"):
        ask(guest, host=stranger.address)
    host.nodes.answer(guest.address, False)
    assert follow(guest) == {"status": "refused"}
    ask(guest)                                                 # une nouvelle demande reste possible
    host.nodes.answer(guest.address, True)
    assert follow(guest) == {"status": "accepted", "rpcUrl": host.s.rpc_url, "ipfsUrl": host.s.ipfs_url}
    with pytest.raises(ValueError):
        host.nodes.answer(guest.address, False)                # décision déjà prise

    # Sans nœud associé : pas de publication, et pas d'hébergement d'une autre organisation
    newcomer = _node_agent(tmp_path, guest, {stranger.address})
    with pytest.raises(NodeRequired):
        newcomer.publish([IOC("ipv4", "185.220.101.4")], title="x")
    with pytest.raises(ValueError, match="pas ses propres nœuds"):
        newcomer.nodes.receive_request(*_signed(stranger, "demande d'hébergement", host=guest.address))


def test_gateway_only_lets_agent_exchanges_through(tmp_path, monkeypatch):
    """Depuis une autre machine : ni administration, ni connexion, ni méthode Besu sensible."""
    import json

    from fastapi.testclient import TestClient

    from ctiagent import gateway

    (tmp_path / "accounts.json").write_text(json.dumps([{"role": "admin", "name": "C", "address": "0x0", "privateKey": "SECRET"}]))
    (tmp_path / "consortium.key").write_text("00" * 32)
    (tmp_path / "besu.json").write_text('{"contracts": {}}')
    for k, v in {"CTI_ACCOUNTS": "accounts.json", "CTI_CONSORTIUM_KEY_FILE": "consortium.key",
                 "CTI_DEPLOYMENT": "besu.json", "CTI_DATA_DIR": "data"}.items():
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("CTI_COORDINATOR_URL", "http://127.0.0.1:9")  # personne n'y répond : 503 = relayé
    monkeypatch.setenv("CTI_RPC_URL", "http://127.0.0.1:9")
    web = TestClient(gateway.create_gateway())

    assert web.get("/consortium").json() == {"contracts": {}}
    assert web.get("/directory").status_code == 503
    assert web.post("/organizations", json={}).status_code == 503
    for method, path in [("GET", "/organizations"), ("POST", "/auth/login"), ("GET", "/status"), ("POST", "/intel"),
                         ("POST", "/hosting/requests"), ("GET", "/docs"), ("POST", "/organizations/../auth/login"),
                         ("POST", "//organizations"), ("GET", "/auth/config")]:
        assert web.request(method, path, json={}).status_code == 404, path
    call = lambda m: {"jsonrpc": "2.0", "id": 1, "method": m, "params": []}  # noqa: E731
    assert web.post("/rpc", json=call("eth_blockNumber")).status_code == 503
    for body in (call("admin_addPeer"), call("qbft_proposeValidatorVote"), [call("eth_call"), call("admin_peers")], {}, 3):
        assert web.post("/rpc", json=body).status_code == 403, body
    assert web.post("/rpc", json=[]).status_code == 400
    assert web.post("/organizations", content=b"x" * 300_000).status_code == 413


def test_connection_kit_is_complete_and_for_members_only(tmp_path, monkeypatch):
    import io
    import zipfile
    from types import SimpleNamespace

    from eth_account import Account

    from ctiagent import membership, nodes

    admin, atlas, stranger = (Account.create() for _ in range(3))
    net = tmp_path / "network"
    (net / "ipfs").mkdir(parents=True)
    (net / "genesis.json").write_text("{}")
    (net / "ipfs" / "swarm.key").write_text("cle-de-test")
    monkeypatch.setattr(nodes, "ROOT", tmp_path)
    monkeypatch.setattr(nodes, "_founder_besu_ids", lambda: {"bank": "aa", "cert": "bb"})
    monkeypatch.setattr(nodes, "_founder_ipfs", lambda: {"bank": {"ID": "peerBank", "Addrs": ["/ip4/1.2.3.4/tcp/4001"]}})
    coord = _node_agent(tmp_path, admin, {atlas.address}, role="admin")
    coord.chain = SimpleNamespace(c={"registry": SimpleNamespace(address="0xRegistre")})

    def call(self, path, purpose, key=atlas.key):
        import time
        at = int(time.time())
        return SimpleNamespace(json=lambda: coord.registry.kit(at, membership.sign_request(purpose, key, at)))

    monkeypatch.setattr(nodes.NodeManager, "_coordinator", call)
    member = _node_agent(tmp_path, atlas, set())
    z = zipfile.ZipFile(io.BytesIO(member.nodes.kit()))
    files = {n.split("/")[1]: z.read(n).decode() for n in z.namelist()}
    assert set(files) == {"docker-compose.yml", "genesis.json", "swarm.key", "ipfs-init.sh", "LISEZMOI.md"}
    assert files["swarm.key"] == "cle-de-test" and "peerBank" in files["ipfs-init.sh"]
    assert "enode://aa@172.28.0.11:30303,enode://bb@172.28.0.14:30303" in files["docker-compose.yml"]
    assert "127.0.0.1:8608:8545" in files["docker-compose.yml"] and "{" not in files["LISEZMOI.md"]
    assert all("\r" not in t for t in files.values())

    # Organisation sur une autre machine : mêmes nœuds, joints par l'adresse Tailscale du consortium
    member.s.remote = True
    z = zipfile.ZipFile(io.BytesIO(member.nodes.kit()))
    files = {n.split("/")[1]: z.read(n).decode() for n in z.namelist()}
    assert json.loads(files["static-nodes.json"]) == ["enode://aa@100.64.0.7:30303", "enode://bb@100.64.0.7:30333"]
    assert "/ip4/100.64.0.7/tcp/4001" in files["ipfs-init.sh"]
    assert not any("172.28" in t or "network_cti" in t for t in files.values())
    with pytest.raises(PermissionError):
        call(None, "", "kit de connexion", key=stranger.key).json()


def test_keys_stay_in_the_vault(tmp_path, monkeypatch):
    """Avec un coffre : aucune clé lue ni écrite dans un fichier, et aucun repli s'il est verrouillé."""
    import httpx

    from ctiagent import vault
    from ctiagent.config import load_settings
    from ctiagent.service import Agent

    secrets, state = {"bank/account": [{"privateKey": "0x" + "2" * 64}]}, {"sealed": False, "logins": 0}

    def server(req: httpx.Request) -> httpx.Response:
        if state["sealed"]:
            return httpx.Response(503, json={"errors": ["Vault is sealed"]})
        if req.url.path == "/v1/auth/approle/login":
            state["logins"] += 1
            return httpx.Response(200, json={"auth": {"client_token": f"t{state['logins']}"}})
        if req.headers["X-Vault-Token"] != f"t{state['logins']}" or not req.url.path.startswith("/v1/cti/data/orgs/bank/"):
            return httpx.Response(403, json={})
        versions = secrets.setdefault(req.url.path.removeprefix("/v1/cti/data/orgs/"), [])
        if req.method == "GET":
            return httpx.Response(200, json={"data": {"data": versions[-1], "metadata": {"version": len(versions)}}}) \
                if versions else httpx.Response(404, json={"errors": []})
        body = json.loads(req.content)
        if body["options"]["cas"] != len(versions):
            return httpx.Response(400, json={"errors": ["check-and-set parameter did not match"]})
        versions.append(body["data"])
        return httpx.Response(200, json={})

    client = httpx.Client
    monkeypatch.setattr(vault.httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(server), **kw))
    data = tmp_path / "data"
    vault.write_private(data / "vault.json", {"url": "http://coffre"})
    vault.write_private(data / "bank" / "vault.json", {"entry": "approle", "roleId": "bank", "secretId": vault.protect("s")})
    (tmp_path / "accounts.json").write_text(json.dumps([
        {"role": r, "name": r, "address": "0x0", "privateKey": "0x" + "1" * 64} for r in ("bank", "cert")]))
    monkeypatch.setenv("CTI_ACCOUNTS", str(tmp_path / "accounts.json"))
    monkeypatch.setenv("CTI_DATA_DIR", str(data))

    s = load_settings("bank")
    assert s.private_key == "0x" + "2" * 64  # celle du coffre, pas celle du fichier
    a = Agent.__new__(Agent)
    a.s, a._vault, a._keys_file = s, s.vault, s.data_dir / "package_keys-aa.json"
    a._keys = a._read_keys()
    key = a._load_or_create_enc_key()
    assert crypto.public_key_bytes(a._load_or_create_enc_key()) == crypto.public_key_bytes(key)
    a._update_keys({"pending:ff": "00"})
    s.vault.update("package_keys-aa", lambda cur: {**cur, "9": "99"})  # autre processus
    state["logins"] += 1                                               # jeton expiré
    a._save_package_key(1, b"\x01", "pending:ff")
    assert secrets["bank/package_keys-aa"][-1] == {"1": "01", "9": "99"}
    assert [p.name for p in s.data_dir.iterdir()] == ["vault.json"]

    with pytest.raises(vault.VaultError, match="refuse"):
        s.vault.call("GET", "cti/data/orgs/cert/account")
    with pytest.raises(vault.VaultError, match="pas dans le coffre"):
        load_settings("cert")
    assert load_settings("cert", secrets=False).private_key == ""
    state["sealed"] = True
    with pytest.raises(vault.VaultError, match="verrouillé"):
        load_settings("bank")
    with pytest.raises(vault.VaultError, match="verrouillé"):
        a._update_keys({"2": "02"})
