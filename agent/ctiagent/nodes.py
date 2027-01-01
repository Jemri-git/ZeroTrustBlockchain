"""Nœuds Besu et IPFS d'une organisation : kit de connexion, association, hébergement par un membre.

Le consortium admet une organisation, mais n'installe pas ses nœuds. Après son admission :
  - soit elle lance elle-même ses nœuds avec le kit, puis les associe : l'agent les vérifie, et le
    coordinateur contrôle qu'ils n'appartiennent pas déjà à une autre organisation ;
  - soit un membre qui a ses propres nœuds accepte de l'héberger.

En attendant, son agent passe par un nœud d'entrée du consortium, seulement pour suivre son adhésion :
la publication et les demandes d'accès restent bloquées par l'agent (pas par les contrats).
Un nœud associé n'est pas validateur : il copie la chaîne et relaie les transactions.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import logging
import os
import threading
import time
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from eth_utils import keccak

from . import membership
from .chain import Chain
from .config import ROOT, load_accounts
from .ipfs import IPFSClient

log = logging.getLogger("ctiagent")

# Organisations fondatrices qui exploitent leurs propres nœuds, dans l'ordre de network/nodes/
FOUNDERS = ("bank", "hospital", "telecom", "cert")
# Ports de liaison des fondateurs, partagés dans le réseau privé par network/vpn.py
FOUNDER_BESU_PORT = {"bank": 30303, "hospital": 30313, "telecom": 30323, "cert": 30333}
FOUNDER_IPFS_PORT = {"bank": 4001, "hospital": 4011, "telecom": 4021, "cert": 4031}
FOUNDER_BESU_IP = {"bank": "172.28.0.11", "hospital": "172.28.0.12", "telecom": "172.28.0.13", "cert": "172.28.0.14"}
DOCKER_NETWORK = "network_cti"
MAX_LAG = 5          # blocs de retard tolérés pour considérer la copie à jour
REQUEST_TTL = 120    # durée de validité d'une demande signée (secondes)


class NodeRequired(Exception):
    """L'organisation doit d'abord associer un nœud."""


# ------------------------------------------------------------------ registre des nœuds (coordinateur)

def _founder_besu_ids() -> dict[str, str]:
    out = {}
    for i, role in enumerate(FOUNDERS, start=1):
        path = ROOT / "network" / "nodes" / f"node{i}" / "key.pub"
        if path.exists():
            out[role] = path.read_text().strip().removeprefix("0x")
    return out


def _founder_ipfs() -> dict[str, dict]:
    """Identifiant et adresse des nœuds IPFS des fondateurs qui répondent."""
    spec = importlib.util.spec_from_file_location("ipfs_peering", ROOT / "network" / "ipfs_peering.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out = {}
    for role, (api, ip) in module.NODES.items():
        try:
            peer = httpx.post(f"{api}/api/v0/id", timeout=3).json()["ID"]
        except (httpx.HTTPError, ValueError, KeyError):
            continue
        out[role] = {"ID": peer, "Addrs": [f"/ip4/{ip}/tcp/4001"]}
    return out


def proof_text(account: str, besu_id: str) -> str:
    """Texte signé par la clé du nœud IPFS : il prouve que l'organisation contrôle ce nœud."""
    return f"CTI-Chain : association du nœud Besu {besu_id} et de ce nœud IPFS à {account}"


class NodeRegistry:
    """Chez le coordinateur : quel nœud appartient à quelle organisation, et remise du kit."""

    def __init__(self, agent):
        self.agent = agent
        self.path: Path = agent.s.data_dir / "nodes.json"
        self._lock = threading.Lock()

    def _load(self) -> dict[str, dict]:
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def _member(self, at: int, signature: str, purpose: str) -> str:
        """Compte du membre actif qui a signé la demande."""
        self.agent._require_coordinator()
        return self.agent.active_signer(purpose, at, signature)

    def kit(self, at: int, signature: str) -> dict:
        """Éléments de connexion. Ils contiennent swarm.key : réservés aux membres admis."""
        account = self._member(at, signature, "kit de connexion")
        log.info("kit de connexion remis à %s", account)
        net = ROOT / "network"
        besu, ipfs = _founder_besu_ids(), _founder_ipfs()
        key = self.agent.s.consortium_key
        return {
            # Pour une organisation sur une autre machine : mêmes nœuds, joints par l'adresse du consortium
            "remote": {"besu": [[i, FOUNDER_BESU_PORT[r]] for r, i in besu.items()],
                       "ipfs": [[p["ID"], FOUNDER_IPFS_PORT[r]] for r, p in ipfs.items()]},
            # Clé commune des membres, qui sert à repérer les doublons sans révéler les indicateurs
            "consortiumKey": key.hex() or None,
            "genesis": (net / "genesis.json").read_text(encoding="utf-8"),
            "swarmKey": (net / "ipfs" / "swarm.key").read_text(encoding="utf-8"),
            "bootnodes": [f"enode://{i}@{FOUNDER_BESU_IP[r]}:30303" for r, i in besu.items()],
            "ipfsPeers": list(ipfs.values()),
            "contracts": {k: v.address for k, v in self.agent.chain.c.items()},
        }

    def test_file(self, at: int, signature: str) -> dict:
        """Fichier d'essai déposé sur un nœud IPFS du consortium : le nœud d'un membre doit pouvoir le lire."""
        self._member(at, signature, "essai des nœuds")
        data = b"CTI-Chain : essai d'echange " + os.urandom(16)
        return {"cid": self.agent.ipfs.add(data, pin=False), "sha256": hashlib.sha256(data).hexdigest(),
                "peers": [p["ID"] for p in _founder_ipfs().values()]}

    def hosts(self, at: int, signature: str) -> list[dict]:
        """Membres actifs qui ont leurs propres nœuds et peuvent donc héberger une autre organisation."""
        reader = self._member(at, signature, "liste des hébergeurs")
        own = {a["address"] for a in load_accounts() if a["role"] in FOUNDERS} | set(self._load())
        return [{"account": e["account"], "name": e["name"]} for e in self.agent.directory()
                if e["status"] == "Active" and e["account"] in own and e["account"] != reader]

    def associate(self, record: dict, signature: str) -> dict:
        """Enregistre (mode « own ») ou libère (mode « hosted ») les nœuds d'une organisation."""
        self.agent._require_coordinator()
        account = self.agent.active_signer("association de nœuds", record.get("at", 0), signature, record)
        if record.get("account") != account:
            raise PermissionError("l'association n'est pas signée par le compte de l'organisation")
        with self._lock:
            nodes = self._load()
            if record.get("mode") == "own":
                besu, peer = str(record.get("besuId", "")), str(record.get("peerId", ""))
                self._check_free(account, besu, peer, nodes)
                if not self.agent.ipfs.verify(peer, proof_text(account, besu), str(record.get("ipfsProof", ""))):
                    raise PermissionError("le nœud IPFS n'a pas signé l'association : son contrôle n'est pas prouvé")
                nodes[account] = {"besuId": besu, "peerId": peer, "at": record["at"]}
            else:
                nodes.pop(account, None)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(nodes, indent=2), encoding="utf-8")
            tmp.replace(self.path)
        return {"account": account, "mode": record.get("mode")}

    def _check_free(self, account: str, besu: str, peer: str, nodes: dict) -> None:
        if not besu or not peer:
            raise ValueError("identifiants de nœuds manquants")
        roles = {a["role"]: a["address"] for a in load_accounts()}
        besu_owner = {i: roles.get(r) for r, i in _founder_besu_ids().items()}
        ipfs_owner = {p["ID"]: roles.get(r) for r, p in _founder_ipfs().items()}
        for owner, n in nodes.items():
            besu_owner[n["besuId"]] = owner
            ipfs_owner[n["peerId"]] = owner
        for kind, owner in (("Besu", besu_owner.get(besu)), ("IPFS", ipfs_owner.get(peer))):
            if owner and owner != account:
                raise ValueError(f"ce nœud {kind} est déjà associé à une autre organisation : "
                                 "pour l'utiliser, demandez l'hébergement à ce membre")


# ------------------------------------------------------------------ nœuds de l'organisation

def _check_url(url: str) -> str:
    u = urlsplit(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.query or u.fragment:
        raise ValueError(f"adresse invalide : {url} (exemple : http://127.0.0.1:8606)")
    return url.strip().rstrip("/")


class NodeManager:
    """Chez chaque organisation : état de ses nœuds, association et hébergement."""

    def __init__(self, agent):
        self.agent = agent
        self.s = agent.s
        self.file: Path = self.s.data_dir / "node.json"
        self.guests_file: Path = self.s.data_dir / "hosting.json"
        self._lock = threading.Lock()
        self._busy = threading.Lock()  # une association à la fois
        self._entry: Chain | None = None
        self._next_poll = 0.0

    # ---- état

    def _read(self, path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    def _write(self, path: Path, data: dict) -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)

    def state(self) -> dict:
        """Association en cours, sans aucun accès au réseau."""
        data = self._read(self.file)
        base = {"mode": None, "host": None, "pending": data.get("pending"),
                "requests": sum(g["status"] == "pending" for g in self._read(self.guests_file).values()),
                "rpcUrl": self.s.rpc_url, "ipfsUrl": self.s.ipfs_url}
        if data.get("active"):
            return {**base, **data["active"]}
        if self.s.role in FOUNDERS:
            return {**base, "mode": "own"}
        if self.s.role in ("admin", "mallory"):  # comptes de démonstration sans nœud
            return {**base, "mode": "hosted", "host": "Banque"}
        return base

    def require(self) -> None:
        if self.state()["mode"] is None:
            raise NodeRequired("associez d'abord un nœud à votre organisation (onglet « Mon nœud »)")

    @property
    def entry(self) -> Chain:
        """Nœud d'entrée du consortium : référence des vérifications, même si nos nœuds sont arrêtés."""
        if self._entry is None:
            self._entry = Chain(self.s.entry_rpc_url, self.s.deployment_file, self.s.private_key)
        return self._entry

    def _activate(self, active: dict) -> None:
        """Bascule l'agent sur ses nouveaux nœuds, sans redémarrage."""
        chain = Chain(active["rpcUrl"], self.s.deployment_file, self.s.private_key)
        ipfs = IPFSClient(active["ipfsUrl"])
        with self._lock:
            self._write(self.file, {"active": active})
        self.s.rpc_url, self.s.ipfs_url = active["rpcUrl"], active["ipfsUrl"]
        self.agent.chain, self.agent.ipfs = chain, ipfs
        log.info("nœuds associés (%s) : %s, %s", active["mode"], active["rpcUrl"], active["ipfsUrl"])

    def view(self) -> dict:
        """État complet pour le dashboard."""
        st = self.state()
        health = {"besu": None, "block": None, "peers": None, "validator": None}
        try:
            w3 = self.agent.chain.w3
            health.update(besu=True, block=w3.eth.block_number, peers=w3.net.peer_count)
            if st.get("besuId"):
                health["validator"] = self._is_validator(st["besuId"])
        except Exception:  # noqa: BLE001 - nœud arrêté : l'onglet doit rester utilisable
            health["besu"] = False
        health["ipfs"] = self.agent.ipfs.is_up()
        besu_port, ipfs_port = self._ports()
        guests = [{"account": a, **g} for a, g in self._read(self.guests_file).items()]
        return {**st, **health, "guests": guests, "canHost": st["mode"] == "own",
                "remote": self.s.remote,
                "configurable": self.s.role not in FOUNDERS + ("admin", "mallory"),
                "suggested": {"rpcUrl": f"http://127.0.0.1:{besu_port}", "ipfsUrl": f"http://127.0.0.1:{ipfs_port}"}}

    # ---- kit de connexion

    def _ports(self) -> tuple[int, int]:
        offset = (self.s.port or 8199) - 8100
        return 8600 + offset, 5100 + offset

    def _coordinator(self, path: str, purpose: str) -> httpx.Response:
        at = int(time.time())
        return self._post(f"{self.s.coordinator_url}{path}",
                          {"at": at, "signature": membership.sign_request(purpose, self.s.private_key, at)})

    @staticmethod
    def _post(url: str, body: dict) -> httpx.Response:
        try:
            r = httpx.post(url, json=body, timeout=30)
        except httpx.HTTPError:
            raise ValueError("l'agent du destinataire est injoignable : réessayez plus tard") from None
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise ValueError(str(detail))
        return r

    def kit(self) -> bytes:
        """Archive à décompresser sur la machine de l'organisation, puis « docker compose up -d »."""
        k = self._coordinator("/organizations/kit", "kit de connexion").json()
        besu_port, ipfs_port = self._ports()
        head = {"ip_besu": "", "ip_ipfs": ""}
        files = {}
        if self.s.remote:
            host = urlsplit(self.s.coordinator_url).hostname
            enodes = [f"enode://{i}@{host}:{port}" for i, port in k["remote"]["besu"]]
            peers = [{"ID": i, "Addrs": [f"/ip4/{host}/tcp/{port}"]} for i, port in k["remote"]["ipfs"]]
            files["static-nodes.json"] = json.dumps(enodes, indent=2)
            # Liaisons directes : la découverte automatique (UDP) annoncerait des adresses internes à Docker
            head["links"] = "- --static-nodes-file=/config/static-nodes.json\n      - --discovery-enabled=false"
            head["static"] = "\n      - ./static-nodes.json:/config/static-nodes.json:ro"
            head["footer"] = f"# Les nœuds du consortium sont joints à l'adresse {host}, par le réseau privé Tailscale.\n"
        else:
            peers = k["ipfsPeers"]
            head["links"] = "- --bootnodes=" + ",".join(k["bootnodes"])
            head["static"] = ""
            for name, n in (("ip_besu", 100), ("ip_ipfs", 150)):
                head[name] = f"\n    networks: {{ cti: {{ ipv4_address: 172.28.0.{n + (besu_port - 8600) % 50} }} }}"
            head["footer"] = ("# En laboratoire, ce réseau Docker remplace le VPN qui relierait les organisations.\n"
                              f"networks:\n  cti:\n    external: true\n    name: {DOCKER_NETWORK}\n")
        values = {"role": self.s.role, "name": self.s.name, "besu_port": besu_port, "ipfs_port": ipfs_port,
                  **head,
                  "contracts": "\n".join(f"- {n} : `{a}`" for n, a in k["contracts"].items())}
        files |= {
            "docker-compose.yml": COMPOSE.format(**values),
            "genesis.json": k["genesis"],
            "swarm.key": k["swarmKey"],
            "ipfs-init.sh": IPFS_INIT.replace("__PEERS__", json.dumps(peers)),
            "LISEZMOI.md": README.format(**values),
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, text in files.items():
                # fins de ligne Unix : le script est exécuté dans un conteneur Linux
                z.writestr(f"cti-noeud-{self.s.role}/{name}", text.replace("\r\n", "\n"))
        return buf.getvalue()

    def consortium_key(self) -> bytes:
        """Clé commune, demandée au coordinateur à la première publication puis gardée sur cette machine."""
        value = self._coordinator("/organizations/kit", "kit de connexion").json().get("consortiumKey")
        if not value:
            raise ValueError("le coordinateur n'a pas transmis la clé commune du consortium")
        if self.s.vault:
            self.s.vault.write("consortium", {"key": value})
            return bytes.fromhex(value)
        path = Path(os.environ.get("CTI_CONSORTIUM_KEY_FILE", ROOT / "network" / "consortium.key"))
        path.write_text(value, encoding="utf-8")
        return bytes.fromhex(value)

    def directory(self) -> list[dict]:
        try:
            r = httpx.get(f"{self.s.coordinator_url}/directory", timeout=20)
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError):
            raise ValueError("l'annuaire du coordinateur est injoignable") from None

    # ---- vérification

    @staticmethod
    def _rpc(chain: Chain, method: str, *params):
        r = chain.w3.provider.make_request(method, list(params))
        if "error" in r:
            raise ValueError(f"{method} : {r['error'].get('message', 'refusé')}")
        return r["result"]

    def _is_validator(self, besu_id: str) -> bool:
        address = "0x" + keccak(bytes.fromhex(besu_id))[-20:].hex()
        validators = self._rpc(self.entry, "qbft_getValidatorsByBlockNumber", "latest")
        return address in {v.lower() for v in validators}

    def check(self, rpc_url: str, ipfs_url: str) -> tuple[list[dict], dict]:
        """Contrôles techniques des deux nœuds, comparés au nœud d'entrée du consortium."""
        rpc_url, ipfs_url = _check_url(rpc_url), _check_url(ipfs_url)
        checks: list[dict] = []
        found: dict = {}

        def add(label: str, fn) -> bool:
            try:
                ok, detail = fn()
            except Exception as e:  # noqa: BLE001 - tout échec est un contrôle négatif
                log.info("contrôle « %s » : %s", label, e)
                ok, detail = False, "aucune réponse exploitable"
            checks.append({"label": label, "ok": ok, "detail": detail})
            return ok

        ref = self.entry
        new = Chain(rpc_url, self.s.deployment_file, self.s.private_key)

        def besu_up():
            version = new.w3.client_version
            return True, version.split("/linux")[0]

        def same_chain():
            mine, theirs = new.w3.eth.get_block(0)["hash"], ref.w3.eth.get_block(0)["hash"]
            return mine == theirs, "même bloc d'origine" if mine == theirs else \
                "autre blockchain : utilisez le fichier genesis.json du kit"

        def identity():
            found["besuId"] = self._rpc(new, "admin_nodeInfo")["id"].removeprefix("0x")
            return True, f"nœud {found['besuId'][:12]}…, " + \
                ("validateur" if self._is_validator(found["besuId"]) else "simple nœud, non validateur")

        def peers():
            n = new.w3.net.peer_count
            return n > 0, f"{n} nœud(s) relié(s)" if n else "aucun autre nœud joint : vérifiez le réseau"

        def synced():
            head, target = new.w3.eth.block_number, ref.w3.eth.block_number
            if head < target - MAX_LAG:
                return False, f"copie en cours : bloc {head} sur {target}, réessayez dans un instant"
            at = min(head, target)
            same = new.w3.eth.get_block(at)["hash"] == ref.w3.eth.get_block(at)["hash"]
            return same, f"bloc {head} sur {target}" if same else "les blocs récents diffèrent du consortium"

        def contracts():
            same = all(new.w3.eth.get_code(c.address) == ref.w3.eth.get_code(c.address) != b"" for c in new.c.values())
            return same, f"{len(new.c)} contrats présents" if same else "contrats absents de cette copie"

        if add("Nœud Besu joignable", besu_up) and add("Même blockchain", same_chain):
            add("Identité du nœud Besu", identity)
            add("Relié au réseau Besu", peers)
            if add("Copie à jour", synced):
                add("Contrats du consortium", contracts)

        ipfs = IPFSClient(ipfs_url, timeout=15)

        def ipfs_up():
            found["peerId"] = ipfs.peer_id()
            return True, f"nœud {found['peerId'][:12]}…"

        def ipfs_private():
            found["test"] = self._coordinator("/organizations/nodes/test", "essai des nœuds").json()
            n = len(set(found["test"]["peers"]) & (ipfs.peers() | {found["peerId"]}))
            return n > 0, f"relié à {n} nœud(s) du consortium" if n else \
                "relié à aucun nœud du consortium : vérifiez swarm.key"

        def ipfs_exchange():
            ok = hashlib.sha256(ipfs.cat(found["test"]["cid"])).hexdigest() == found["test"]["sha256"]
            return ok, "fichier d'essai reçu du consortium" if ok else "fichier d'essai incorrect"

        if add("Nœud IPFS joignable", ipfs_up) and add("Réseau IPFS privé", ipfs_private):
            add("Échange de fichiers IPFS", ipfs_exchange)
        found.pop("test", None)
        found.update(rpcUrl=rpc_url, ipfsUrl=ipfs_url)
        return checks, found

    # ---- nœuds propres

    def _require_member(self) -> None:
        if self.entry.call("participants", "getParticipant", self.s.address)[3] != 2:  # Active
            raise PermissionError("réservé aux organisations admises : attendez le vote des membres")
        if self.s.role in FOUNDERS + ("admin", "mallory"):
            raise PermissionError("les nœuds de cette organisation sont définis par le laboratoire")

    def _declare(self, record: dict) -> None:
        record = {"account": self.s.address, "at": int(time.time()), **record}
        signature = membership.sign_request("association de nœuds", self.s.private_key, record["at"], record)
        self._post(f"{self.s.coordinator_url}/organizations/nodes", {"record": record, "signature": signature})

    def associate(self, rpc_url: str, ipfs_url: str) -> dict:
        """Vérifie les nœuds indiqués, prouve leur contrôle, les déclare, puis y bascule l'agent."""
        self._require_member()
        with self._busy:
            checks, found = self.check(rpc_url, ipfs_url)
            if not all(c["ok"] for c in checks):
                return {"associated": False, "checks": checks}
            try:
                proof = IPFSClient(found["ipfsUrl"]).sign(proof_text(self.s.address, found["besuId"]))
                self._declare({"mode": "own", "besuId": found["besuId"], "peerId": found["peerId"], "ipfsProof": proof})
            except (ValueError, httpx.HTTPError) as e:
                checks.append({"label": "Nœuds propres à votre organisation", "ok": False, "detail": str(e)})
                return {"associated": False, "checks": checks}
            checks.append({"label": "Nœuds propres à votre organisation", "ok": True,
                           "detail": "association signée et enregistrée par le coordinateur"})
            self._activate({"mode": "own", "since": int(time.time()), **found})
            return {"associated": True, "checks": checks}

    # ---- hébergement : côté organisation hébergée

    def hosts(self) -> list[dict]:
        return self._coordinator("/organizations/hosts", "liste des hébergeurs").json()

    def _agent_url(self, account: str) -> dict:
        entry = next((e for e in self.directory() if e["account"] == account and e["status"] == "Active"), None)
        if entry is None or not entry["agentUrl"]:
            raise ValueError("ce membre est introuvable dans l'annuaire")
        return entry

    def ask_host(self, account: str) -> dict:
        self._require_member()
        if self.s.remote:  # les nœuds d'un membre n'acceptent que les connexions de sa propre machine
            raise ValueError("l'hébergement n'est possible que sur la machine du membre : associez vos propres nœuds")
        if account not in {h["account"] for h in self.hosts()}:
            raise ValueError("ce membre ne peut pas vous héberger")
        host = self._agent_url(account)
        self._ask(host["agentUrl"], account, "/hosting/requests", "demande d'hébergement")
        with self._lock:
            self._write(self.file, {**self._read(self.file),
                                    "pending": {"account": account, "name": host["name"], "status": "pending"}})
        return self.state()

    def _ask(self, url: str, host: str, path: str, purpose: str) -> dict:
        record = {"account": self.s.address, "host": host, "at": int(time.time())}
        signature = membership.sign_request(purpose, self.s.private_key, record["at"], record)
        return self._post(url + path, {"record": record, "signature": signature}).json()

    def follow_request(self) -> bool:
        """Appelé régulièrement : applique la réponse de l'hébergeur dès qu'elle est connue."""
        pending = self._read(self.file).get("pending")
        if not pending or pending["status"] != "pending" or time.time() < self._next_poll:
            return False
        self._next_poll = time.time() + 5
        answer = self._ask(self._agent_url(pending["account"])["agentUrl"], pending["account"],
                           "/hosting/status", "suivi d'hébergement")
        if answer["status"] == "refused":
            with self._lock:
                self._write(self.file, {**self._read(self.file), "pending": {**pending, "status": "refused"}})
            return True
        if answer["status"] != "accepted":
            return False
        with self._busy:
            checks, found = self.check(answer["rpcUrl"], answer["ipfsUrl"])
            failed = [c["label"] for c in checks if not c["ok"]]
            if failed:
                log.warning("nœuds de l'hébergeur non utilisables pour l'instant : %s", ", ".join(failed))
                return False
            self._declare({"mode": "hosted", "host": pending["account"]})
            self._activate({"mode": "hosted", "host": pending["name"], "since": int(time.time()), **found})
        return True

    # ---- hébergement : côté membre hébergeur

    def _guest(self, record: dict, signature: str, purpose: str) -> str:
        account = self.agent.active_signer(purpose, record.get("at", 0), signature, record)
        if record.get("account") != account or record.get("host") != self.s.address:
            raise PermissionError("demande d'hébergement mal adressée")
        return account

    def receive_request(self, record: dict, signature: str) -> dict:
        account = self._guest(record, signature, "demande d'hébergement")
        if self.state()["mode"] != "own":
            raise ValueError("cette organisation n'a pas ses propres nœuds")
        with self._lock:
            guests = self._read(self.guests_file)
            if guests.get(account, {}).get("status") != "accepted":
                self.agent._names_cache = (0.0, {})
                guests[account] = {"name": self.agent.names().get(account), "status": "pending", "at": record["at"]}
                self._write(self.guests_file, guests)
            return {"status": guests[account]["status"]}

    def request_status(self, record: dict, signature: str) -> dict:
        status = self._read(self.guests_file).get(self._guest(record, signature, "suivi d'hébergement"), {}).get("status")
        if status == "accepted":  # l'adresse des nœuds n'est donnée qu'après l'accord
            return {"status": status, "rpcUrl": self.s.rpc_url, "ipfsUrl": self.s.ipfs_url}
        return {"status": status or "unknown"}

    def answer(self, account: str, accept: bool) -> dict:
        with self._lock:
            guests = self._read(self.guests_file)
            if guests.get(account, {}).get("status") != "pending":
                raise ValueError("aucune demande d'hébergement en attente pour cette organisation")
            guests[account]["status"] = "accepted" if accept else "refused"
            self._write(self.guests_file, guests)
            return {"account": account, **guests[account]}


# ------------------------------------------------------------------ fichiers du kit

COMPOSE = """# Nœuds de {name} pour CTI-Chain : un nœud Besu (non validateur) et un nœud IPFS privé.
# Démarrage : docker compose up -d
name: cti-noeud-{role}

services:
  besu:
    image: hyperledger/besu:24.12.2
    container_name: cti-besu-{role}
    restart: unless-stopped
    environment:
      BESU_OPTS: "-Xmx512m"
    # Pas de --node-private-key-file : le nœud crée sa propre clé au premier démarrage.
    entrypoint:
      - /opt/besu/bin/besu
      - --genesis-file=/config/genesis.json
      - --data-path=/opt/besu/data
      - --sync-mode=FULL
      - --min-gas-price=0
      - --rpc-http-enabled
      - --rpc-http-api=ETH,NET,WEB3,QBFT,ADMIN
      - --rpc-http-host=0.0.0.0
      - --host-allowlist=*
      - --p2p-port=30303
      {links}
      - --logging=INFO
    volumes:
      - ./genesis.json:/config/genesis.json:ro{static}
      - besu:/opt/besu/data
    ports: ["127.0.0.1:{besu_port}:8545"]{ip_besu}

  ipfs:
    image: ipfs/kubo:v0.32.1
    container_name: cti-ipfs-{role}
    restart: unless-stopped
    environment:
      LIBP2P_FORCE_PNET: "1"     # refuse tout pair hors du réseau privé
      IPFS_PROFILE: server
    volumes:
      - ./swarm.key:/data/ipfs/swarm.key:ro
      - ./ipfs-init.sh:/container-init.d/001-private.sh:ro
      - ipfs:/data/ipfs
    ports: ["127.0.0.1:{ipfs_port}:5001"]{ip_ipfs}

volumes:
  besu:
  ipfs:

{footer}"""

IPFS_INIT = """#!/bin/sh
# Nœud IPFS privé, relié aux nœuds du consortium.
set -e
ipfs bootstrap rm --all
ipfs config --json Routing.Type '"dht"'
ipfs config Addresses.API /ip4/0.0.0.0/tcp/5001
ipfs config --json Gateway.NoFetch true
ipfs config --json Swarm.DisableNatPortMap true
ipfs config --json Swarm.AddrFilters '[]'
ipfs config --json Addresses.NoAnnounce '[]'
ipfs config --json Peering.Peers '__PEERS__'
"""

README = """# Kit de connexion CTI-Chain : {name}

**Ce dossier contient `swarm.key`, la clé du réseau IPFS privé. Ne le diffusez pas.**

## Installation

1. Ouvrez un terminal dans ce dossier, Docker Desktop étant lancé.
2. Démarrez vos nœuds :

   ```powershell
   docker compose up -d
   ```

3. Dans CTI-Chain, ouvrez l'onglet **Mon nœud** et indiquez :
   - Besu : `http://127.0.0.1:{besu_port}`
   - IPFS : `http://127.0.0.1:{ipfs_port}`
4. Cliquez sur **Vérifier et associer**. Si la copie de la blockchain est encore en cours, réessayez un peu plus tard.

Arrêter les nœuds sans perdre leurs données : `docker compose stop`.

## Contenu

- `genesis.json` : définition de la blockchain du consortium.
- `swarm.key` : clé du réseau IPFS privé.
- `ipfs-init.sh` : réglages du nœud IPFS.
- `docker-compose.yml` : les deux nœuds.

Votre nœud Besu garde une copie de la blockchain et transmet vos transactions. Il n'est pas validateur.

## Contrats

{contracts}
"""
