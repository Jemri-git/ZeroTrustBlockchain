"""Tests de bout en bout sur le réseau de laboratoire (Besu + IPFS).

Prérequis : réseau démarré, contrats déployés (deployments/besu.json) et organisations
inscrites (python -m ctiagent onboard). Les tests sont ignorés si le réseau est absent.
"""
import os
import uuid

import httpx
import pytest

from ctiagent import crypto
from ctiagent.config import load_settings
from ctiagent.service import Agent, NoKeyYet
from ctiagent.stix_utils import IOC


def _network_up() -> bool:
    try:
        httpx.post("http://127.0.0.1:8545", json={"jsonrpc": "2.0", "method": "eth_blockNumber", "id": 1}, timeout=2)
        httpx.post("http://127.0.0.1:5001/api/v0/id", timeout=2)
        return True
    except httpx.HTTPError:
        return False


pytestmark = pytest.mark.skipif(not _network_up(), reason="réseau de laboratoire non démarré")


@pytest.fixture(scope="module")
def agents():
    return {r: Agent(load_settings(r)) for r in ["bank", "hospital", "telecom", "cert", "mallory"]}


def _unique_iocs(n=3):
    tag = uuid.uuid4().hex[:10]
    return [IOC("domain", f"login-{tag}-{i}.example-phish.com", "domaine de phishing") for i in range(n)] + [
        IOC("ipv4", "10.1.2.3", "IP interne qui doit être retirée")
    ]


def _review(agents, producer, result, approve: bool):
    by_addr = {a.s.address: a for a in agents.values()}
    for r in result["reviewers"]:
        reviewer = by_addr[r]
        content = reviewer.fetch(result["intelId"])  # le relecteur a reçu sa clé
        assert content["integrity"] == "vérifiée"
        out = reviewer.vote(result["intelId"], approve, True)
    return out


def test_publication_review_and_access_flow(agents):
    bank, hospital = agents["bank"], agents["hospital"]
    res = bank.publish(_unique_iocs(), tlp="AMBER", title="Campagne de phishing bancaire")

    # Anonymisation : l'IP interne est retirée avant chiffrement
    assert [r["ioc"]["value"] for r in res["removed"]] == ["10.1.2.3"]
    assert bank.s.address not in res["reviewers"] and len(res["reviewers"]) == 3

    # Rien de lisible sur la chaîne ni sur IPFS sans clé
    info = bank.chain.intel(res["intelId"])
    raw = bank.ipfs.cat(info["cid"])
    assert b"example-phish" not in raw and raw.startswith(crypto.PACKAGE_MAGIC)

    out = _review(agents, bank, res, approve=True)
    assert out["status"] == "Validated"

    consumer = next(a for a in agents.values() if a.s.address not in res["reviewers"] and a is not bank)
    with pytest.raises(NoKeyYet):
        consumer.fetch(res["intelId"])
    balance_before = bank.chain.call("token", "balanceOf", bank.s.address)
    consumer.request_access(res["intelId"])  # TLP:AMBER : 5 CTI payés au producteur
    assert bank.chain.call("token", "balanceOf", bank.s.address) == balance_before + 5 * 10**18
    assert bank.process_events() >= 1  # l'agent du producteur remet l'enveloppe de clé
    content = consumer.fetch(res["intelId"])
    assert {i["value"] for i in content["iocs"]} == {k["value"] for k in res["kept"]}
    assert len(content["iocs"]) == 3

    export = consumer.export(res["intelId"], "wazuh")
    assert export["content"].count("\n") == 3 and os.path.exists(export["path"])


def test_single_dissenting_reviewer_does_not_block(agents):
    bank = agents["bank"]
    res = bank.publish(_unique_iocs(1), tlp="GREEN", title="Vote 2 pour / 1 contre")
    by_addr = {a.s.address: a for a in agents.values()}
    votes = [True, True, False]
    for addr, approve in zip(res["reviewers"], votes):
        out = by_addr[addr].vote(res["intelId"], approve, approve)
    assert out["status"] == "Validated"


def test_tampered_package_is_refused(agents, monkeypatch):
    bank = agents["bank"]
    res = bank.publish(_unique_iocs(1), tlp="GREEN", title="Test d'intégrité")
    good = bank.ipfs.cat(res["cid"])
    tampered = good[:-1] + bytes([good[-1] ^ 1])
    monkeypatch.setattr(bank.ipfs, "cat", lambda cid: tampered)
    with pytest.raises(crypto.IntegrityError):
        bank.fetch(res["intelId"])


def test_duplicate_is_refused(agents):
    iocs = _unique_iocs(2)
    agents["telecom"].publish(iocs, tlp="GREEN", title="Original")
    from ctiagent.chain import ChainError

    with pytest.raises(ChainError, match="DuplicateIntel"):
        agents["cert"].publish(list(reversed(iocs)), tlp="GREEN", title="Copie")


def test_malicious_producer_is_rejected_and_loses_reputation(agents):
    mallory = agents["mallory"]
    before = mallory.chain.call("reputation", "reputationOf", mallory.s.address)
    res = mallory.publish([IOC("domain", f"www-{uuid.uuid4().hex[:8]}.wikipedia.org", "faux indicateur")],
                          tlp="GREEN", title="Faux IoC (empoisonnement)")
    out = _review(agents, mallory, res, approve=False)
    assert out["status"] == "Rejected"
    assert mallory.chain.call("reputation", "reputationOf", mallory.s.address) < before


def test_api_requires_login_and_respects_profiles(monkeypatch):
    """Accès à l'API d'un agent (mode local) : connexion obligatoire et permissions par profil."""
    import secrets

    monkeypatch.setenv("CTI_AUTH", "local")

    from fastapi.testclient import TestClient

    from ctiagent.api import create_app
    from ctiagent.auth import UserStore

    pw = secrets.token_urlsafe(12)
    logins = {p: f"test-{p}-{uuid.uuid4().hex[:6]}" for p in ("lecteur", "analyste", "responsable")}
    stores = [UserStore(load_settings(r).data_dir) for r in ("telecom", "admin")]
    for store in stores:
        for profile, name in logins.items():
            store.add(name, profile, pw)
    try:
        org, coord = TestClient(create_app("telecom")), TestClient(create_app("admin"))

        def auth(client, profile):
            r = client.post("/auth/login", json={"login": logins[profile], "password": pw})
            assert r.status_code == 200
            return {"Authorization": f"Bearer {r.json()['token']}"}

        # sans session : tout est refusé, sauf l'annuaire et le dépôt de dossier
        for path in ("/status", "/intel", "/intel/1/content"):
            assert org.get(path).status_code == 401
        assert org.get("/intel", headers={"Authorization": "Bearer faux"}).status_code == 401
        assert org.post("/auth/login", json={"login": logins["lecteur"], "password": "faux"}).status_code == 401
        assert coord.get("/directory").status_code == 200

        reader, analyst, manager = auth(org, "lecteur"), auth(org, "analyste"), auth(org, "responsable")
        body = {"title": "t", "tlp": "GREEN", "iocs": [{"type": "domain", "value": "x.example-test.com"}]}
        assert org.get("/intel", headers=reader).status_code == 200
        assert org.post("/intel", json=body, headers=reader).status_code == 403
        assert org.post("/intel/1/vote", json={"approve": True}, headers=reader).status_code == 403
        assert org.post("/intel/1/access", headers=analyst).status_code == 403  # dépense de tokens
        assert org.post("/intel/1/revoke", headers=analyst).status_code == 403
        assert org.get("/auth/me", headers=manager).json()["permissions"] == \
            ["access", "membership", "misp", "node", "publish", "read", "review", "revoke"]

        # décisions d'adhésion : profil responsable ET agent du coordinateur
        decision = {"action": "suspend", "justification": "test"}
        assert org.patch(f"/organizations/{agents_address('bank')}", json=decision, headers=manager).status_code == 403
        assert coord.patch(f"/organizations/{agents_address('bank')}", json=decision,
                           headers=auth(coord, "analyste")).status_code == 403

        # déconnexion : le jeton ne sert plus
        assert org.post("/auth/logout", headers=reader).status_code == 200
        assert org.get("/intel", headers=reader).status_code == 401
    finally:
        for store in stores:
            for name in logins.values():
                store.remove(name)


def agents_address(role):
    return load_settings(role).address


def _keycloak_up() -> bool:
    try:
        return httpx.get("http://127.0.0.1:8080/realms/cti-chain", timeout=2).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.mark.skipif(not _keycloak_up(), reason="Keycloak non démarré")
def test_keycloak_tokens_and_organisation(monkeypatch):
    """Mode Keycloak : jeton vérifié, organisation de l'utilisateur et profil appliqués par l'agent."""
    import secrets
    import sys
    from pathlib import Path

    from fastapi.testclient import TestClient

    from ctiagent.api import create_app

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "network"))
    import setup_keycloak as kc

    monkeypatch.setenv("CTI_AUTH", "keycloak")
    admin, pw, tag = kc.Admin(), secrets.token_urlsafe(14), uuid.uuid4().hex[:6]
    logins = {"lecteur": f"test.lecteur.{tag}", "responsable": f"test.responsable.{tag}"}
    for profile, login in logins.items():
        admin.upsert_user(login, "telecom", "Télécom", profile, pw)
    try:
        def token(login):
            r = httpx.post(f"{kc.KC}/realms/cti-chain/protocol/openid-connect/token",
                           data={"grant_type": "password", "client_id": "cti-cli", "username": login, "password": pw})
            assert r.status_code == 200
            return {"Authorization": f"Bearer {r.json()['access_token']}"}

        telecom, bank = TestClient(create_app("telecom")), TestClient(create_app("bank"))
        assert telecom.get("/auth/config").json()["mode"] == "keycloak"
        reader, manager = token(logins["lecteur"]), token(logins["responsable"])

        me = telecom.get("/auth/me", headers=manager).json()
        assert me["login"] == logins["responsable"] and me["profile"] == "responsable"
        assert telecom.get("/intel", headers=reader).status_code == 200
        body = {"title": "t", "tlp": "GREEN", "iocs": [{"type": "domain", "value": "x.example-test.com"}]}
        assert telecom.post("/intel", json=body, headers=reader).status_code == 403   # profil
        assert bank.get("/intel", headers=manager).status_code == 403                 # autre organisation
        assert telecom.post("/auth/login", json={"login": "a", "password": "b"}).status_code == 400

        # jeton modifié (signature invalide) ou absent
        forged = manager["Authorization"][:-4] + ("AAAA" if not manager["Authorization"].endswith("AAAA") else "BBBB")
        assert telecom.get("/intel", headers={"Authorization": forged}).status_code == 401
        assert telecom.get("/intel").status_code == 401
    finally:
        for login in logins.values():
            admin.remove_user(login)


def test_packages_are_replicated_on_the_readers_ipfs_nodes(agents):
    """Chaque organisation a son nœud IPFS : un relecteur qui a vérifié un paquet en garde une copie."""
    bank = agents["bank"]
    res = bank.publish(_unique_iocs(2), tlp="GREEN", title="Réplication IPFS")
    cid = bank.chain.intel(res["intelId"])["cid"]
    assert bank.ipfs.is_pinned(cid)

    _review(agents, bank, res, approve=True)
    by_addr = {a.s.address: a for a in agents.values()}
    nodes = {bank.s.ipfs_url} | {by_addr[r].s.ipfs_url for r in res["reviewers"] if by_addr[r].ipfs.is_pinned(cid)}
    # 3 relecteurs parmi hôpital, télécom, CERT et Mallory (qui partage le nœud de la Banque) :
    # le paquet est donc épinglé sur au moins 3 nœuds distincts.
    assert len(nodes) >= 3


def test_misp_to_misp_through_the_chain(agents):
    """MISP Banque -> CTI-Chain -> MISP Hôpital : provenance et TLP conservés, pas de doublon."""
    from pymisp import MISPEvent, PyMISP

    from ctiagent.sources import MispError, from_misp_event

    bank, hospital = agents["bank"], agents["hospital"]
    try:
        for a in (bank, hospital):
            httpx.get(f"{a.s.misp_url}/users/login", timeout=20).raise_for_status()
    except (httpx.HTTPError, httpx.InvalidURL):
        pytest.skip("instances MISP non démarrées (network/misp/setup_misp.py)")

    misp_bank = PyMISP(bank.s.misp_url, bank.s.misp_key, ssl=True)
    misp_hospital = PyMISP(hospital.s.misp_url, hospital.s.misp_key, ssl=True)
    domain = f"misp-{uuid.uuid4().hex[:10]}.example-phish.com"
    ev = MISPEvent()
    ev.info, ev.distribution = "Phishing vu par la Banque", 1
    ev.add_tag("tlp:green")
    ev.add_attribute("domain", domain, comment="page de phishing", to_ids=True)
    source = misp_bank.add_event(ev, pythonify=True)
    imported = None
    try:
        title, iocs, tlp = from_misp_event(bank.s.misp_url, bank.s.misp_key, source.id)
        assert (title, tlp, [i.value for i in iocs]) == ("Phishing vu par la Banque", "GREEN", [domain])

        res = bank.publish(iocs, tlp=tlp, title=title)
        assert _review(agents, bank, res, approve=True)["status"] == "Validated"
        if hospital.s.address not in res["reviewers"]:
            hospital.request_access(res["intelId"])
            bank.process_events()

        first = hospital.import_to_misp(res["intelId"])
        imported = misp_hospital.get_event(first["mispEventId"], pythonify=True)
        assert first["created"] and imported.info == title
        assert [a.value for a in imported.attributes if a.to_ids] == [domain]
        assert {"tlp:green", "cti-chain"} <= {t.name for t in imported.tags}
        assert any("producteur Banque" in a.value for a in imported.attributes if a.type == "comment")

        # Second import : même événement, pas de doublon
        assert hospital.import_to_misp(res["intelId"]) == {"mispEventId": first["mispEventId"], "created": False}
        # Un renseignement reçu ne repart pas vers le consortium
        with pytest.raises(MispError, match="limitée à votre organisation"):
            from_misp_event(hospital.s.misp_url, hospital.s.misp_key, first["mispEventId"])
    finally:
        misp_bank.delete_event(source.id)
        if imported is not None:
            misp_hospital.delete_event(imported.id)
