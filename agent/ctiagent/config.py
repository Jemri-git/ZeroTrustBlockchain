"""Configuration d'un agent (une instance par organisation).

En laboratoire, la clé de transaction des organisations de démonstration et du
coordinateur est lue dans network/accounts.json (généré par setup_network.py). Une
organisation inscrite avec « ctiagent join » a son compte dans agent/data/<role>/account.json.
Variables d'environnement reconnues : CTI_ROLE, CTI_RPC_URL, CTI_IPFS_URL,
CTI_DEPLOYMENT, CTI_ACCOUNTS, CTI_CONSORTIUM_KEY_FILE, CTI_DATA_DIR,
CTI_MISP_URL, CTI_MISP_KEY (sinon network/misp/agents.json, écrit par setup_misp.py),
CTI_ABUSECH_KEY (Auth-Key abuse.ch, pour URLhaus),
CTI_COORDINATOR_URL (agent du coordinateur : dossiers d'adhésion et annuaire),
CTI_AUTH (keycloak par défaut, ou local), CTI_KEYCLOAK_URL, CTI_KEYCLOAK_REALM.

Si agent/data/vault.json existe, les clés viennent du coffre Vault et non de ces fichiers (voir vault.py).

Sur la machine d'une organisation qui rejoint un consortium hébergé ailleurs, agent/data/consortium.json
(écrit par « ctiagent connect ») indique la passerelle du consortium. Cette machine n'a ni
network/accounts.json ni Keycloak : ses utilisateurs sont gérés par son propre agent (mode local).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from . import vault

ROOT = Path(__file__).resolve().parents[2]  # racine du dépôt cti-chain

# Nœud Besu de chaque organisation (Mallory et le coordinateur n'en exploitent pas).
DEFAULT_RPC = {
    "admin": "http://127.0.0.1:8545",
    "bank": "http://127.0.0.1:8545",
    "hospital": "http://127.0.0.1:8555",
    "telecom": "http://127.0.0.1:8565",
    "cert": "http://127.0.0.1:8575",
    "mallory": "http://127.0.0.1:8545",
}
# Nœud IPFS de chaque organisation (même répartition que les nœuds Besu).
DEFAULT_IPFS = {
    "admin": "http://127.0.0.1:5001",
    "bank": "http://127.0.0.1:5001",
    "hospital": "http://127.0.0.1:5011",
    "telecom": "http://127.0.0.1:5021",
    "cert": "http://127.0.0.1:5031",
    "mallory": "http://127.0.0.1:5001",
}
DEFAULT_PORTS = {"admin": 8100, "bank": 8101, "hospital": 8102, "telecom": 8103, "cert": 8104, "mallory": 8105}


@dataclass
class Settings:
    role: str
    name: str
    address: str
    private_key: str
    rpc_url: str
    ipfs_url: str
    deployment_file: Path
    consortium_key: bytes
    data_dir: Path
    # Nœud d'entrée du consortium, utilisé tant que l'organisation n'a pas associé le sien
    entry_rpc_url: str = DEFAULT_RPC["admin"]
    entry_ipfs_url: str = DEFAULT_IPFS["admin"]
    misp_url: str | None = None
    abusech_key: str | None = None
    misp_key: str | None = None
    port: int | None = None
    coordinator_url: str = "http://127.0.0.1:8100"
    auth_mode: str = "keycloak"
    remote: bool = False  # consortium hébergé sur une autre machine
    keycloak_url: str = "http://127.0.0.1:8080"
    keycloak_realm: str = "cti-chain"
    vault: vault.Vault | None = None  # coffre à clés de l'organisation, s'il est installé


def load_accounts(path: Path | None = None) -> list[dict]:
    path = Path(path or os.environ.get("CTI_ACCOUNTS", ROOT / "network" / "accounts.json"))
    if not path.exists() and gateway_url():
        return []  # consortium hébergé sur une autre machine : pas de comptes de démonstration ici
    return json.loads(Path(path).read_text(encoding="utf-8"))


def data_root() -> Path:
    return Path(os.environ.get("CTI_DATA_DIR", ROOT / "agent" / "data"))


def gateway_url() -> str | None:
    """Passerelle du consortium s'il est hébergé sur une autre machine, sinon None."""
    path = data_root() / "consortium.json"
    return json.loads(path.read_text(encoding="utf-8"))["gateway"] if path.exists() else None


def auth_mode() -> str:
    return os.environ.get("CTI_AUTH") or ("local" if gateway_url() else "keycloak")


def joined_roles() -> list[str]:
    """Organisations inscrites avec « ctiagent join » (hors comptes de démonstration)."""
    return sorted(p.parent.name for p in data_root().glob("*/account.json"))


def _misp_access(role: str) -> dict:
    """URL et clé d'API du MISP de l'organisation ; vide si elle n'en a pas."""
    path = ROOT / "network" / "misp" / "agents.json"
    return json.loads(path.read_text(encoding="utf-8")).get(role, {}) if path.exists() else {}


def load_settings(role: str | None = None, secrets: bool = True) -> Settings:
    """secrets=False : réglages publics seulement (nom, adresse, port), sans lire aucune clé."""
    role = role or os.environ.get("CTI_ROLE", "bank")
    accounts = {a["role"]: a for a in load_accounts()}
    own = data_root() / role / "account.json"
    if role in accounts:
        acct = accounts[role]
    elif own.exists():
        acct = json.loads(own.read_text(encoding="utf-8"))
    else:
        raise SystemExit(f"Rôle inconnu : {role} (attendu : {', '.join(list(accounts) + joined_roles())})")
    key_file = Path(os.environ.get("CTI_CONSORTIUM_KEY_FILE", ROOT / "network" / "consortium.key"))
    data_dir = data_root() / role
    data_dir.mkdir(parents=True, exist_ok=True)
    private_key, common, misp, store = "", b"", {}, None
    if secrets:
        store = vault.open_for(data_root(), role)
        if store:
            account = store.read("account")
            if not account:
                raise vault.VaultError(f"la clé de « {role} » n'est pas dans le coffre : relancez « setup_vault.py installer »")
            private_key = account["privateKey"]
            common = bytes.fromhex((store.read("consortium") or {}).get("key", ""))
            misp = store.read("misp") or {}
        else:
            private_key = acct["privateKey"]
            misp = _misp_access(role)
            # Absente tant que l'organisation n'est pas admise : voir NodeManager.consortium_key
            if key_file.exists() or not gateway_url():
                common = bytes.fromhex(key_file.read_text().strip())
    entry_rpc = acct.get("rpcUrl") or DEFAULT_RPC.get(role, DEFAULT_RPC["admin"])
    entry_ipfs = acct.get("ipfsUrl") or DEFAULT_IPFS.get(role, DEFAULT_IPFS["admin"])
    node_file = data_dir / "node.json"  # nœuds associés dans l'onglet « Mon nœud »
    node = json.loads(node_file.read_text(encoding="utf-8")).get("active") or {} if node_file.exists() else {}
    return Settings(
        role=role,
        name=acct["name"],
        address=acct["address"],
        private_key=private_key,
        rpc_url=os.environ.get("CTI_RPC_URL", node.get("rpcUrl") or entry_rpc),
        ipfs_url=os.environ.get("CTI_IPFS_URL", node.get("ipfsUrl") or entry_ipfs),
        entry_rpc_url=entry_rpc,
        entry_ipfs_url=entry_ipfs,
        deployment_file=Path(os.environ.get("CTI_DEPLOYMENT", ROOT / "contracts" / "deployments" / "besu.json")),
        consortium_key=common,
        data_dir=data_dir,
        misp_url=os.environ.get("CTI_MISP_URL", misp.get("url")),
        misp_key=os.environ.get("CTI_MISP_KEY", misp.get("key")),
        abusech_key=os.environ.get("CTI_ABUSECH_KEY"),
        port=acct.get("port") or DEFAULT_PORTS.get(role),
        coordinator_url=os.environ.get("CTI_COORDINATOR_URL") or gateway_url() or "http://127.0.0.1:8100",
        auth_mode=auth_mode(),
        remote=gateway_url() is not None,
        keycloak_url=os.environ.get("CTI_KEYCLOAK_URL", "http://127.0.0.1:8080"),
        keycloak_realm=os.environ.get("CTI_KEYCLOAK_REALM", "cti-chain"),
        vault=store,
    )
