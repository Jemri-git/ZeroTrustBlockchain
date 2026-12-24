"""Coffre à clés (HashiCorp Vault) des organisations de cette machine.

  python network/vault/setup_vault.py installer   démarre le coffre, crée un accès par organisation et y
                                                  importe une copie des clés (agents arrêtés)
  python network/vault/setup_vault.py ouvrir      déverrouille le coffre après un redémarrage
  python network/vault/setup_vault.py etat        état du coffre et des accès, sans afficher de clé
  python network/vault/setup_vault.py secours     affiche la clé de déverrouillage, à noter hors de ce PC

« installer » peut être relancé : il complète le coffre sans rien y effacer. Les fichiers de clés
d'origine ne sont ni modifiés ni supprimés. La clé de déverrouillage et le jeton d'administration
sont dans network/vault/keys.json (hors dépôt), chiffrés par Windows (DPAPI) : ils ne sont lisibles
que par ce compte Windows. À lancer avec agent\\.venv\\Scripts\\python.
"""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
from eth_account import Account

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "agent"))

from ctiagent import vault  # noqa: E402
from ctiagent.config import data_root, joined_roles, load_accounts  # noqa: E402

URL = "http://127.0.0.1:8200"
KEYS = HERE / "keys.json"
http = httpx.Client(base_url=URL, timeout=15)

# Le nom de l'accès désigne le seul espace autorisé. Pas de suppression.
ORG_POLICY = """
path "cti/data/%s/{{identity.entity.aliases.%s.name}}/*" { capabilities = ["create", "read", "update"] }
"""
# Le service d'inscription ne crée que des accès de membres inscrits, limités à leur espace.
JOIN_POLICY = """
path "auth/approle-membres/role/+" {
  capabilities = ["create", "update"]
  allowed_parameters = { "token_policies" = ["cti-membres"], "token_ttl" = [], "token_max_ttl" = [] }
}
path "auth/approle-membres/role/+/role-id" { capabilities = ["create", "update"] }
path "auth/approle-membres/role/+/secret-id" { capabilities = ["create", "update"] }
"""


def admin(method: str, path: str, body: dict | None = None) -> httpx.Response:
    token = vault.unprotect(json.loads(KEYS.read_text(encoding="utf-8"))["rootToken"])
    return vault.request(http, method, path, token, body)


def must(r: httpx.Response) -> httpx.Response:
    if r.status_code not in (200, 204):
        raise SystemExit(f"  le coffre a refusé une opération (code {r.status_code}) : {r.text[:200]}")
    return r


def status() -> dict:
    return vault.request(http, "GET", "sys/seal-status").json()


def start() -> dict:
    subprocess.run(["docker", "compose", "-f", str(HERE / "docker-compose.yml"), "up", "-d"], check=True)
    for _ in range(60):
        try:
            return status()
        except (vault.VaultError, ValueError):
            time.sleep(1)
    raise SystemExit(f"  le coffre ne démarre pas sur {URL} : docker logs cti-vault")


def unseal() -> None:
    state = start()
    if not state["initialized"]:
        raise SystemExit("  coffre vide : lancez « installer »")
    if not KEYS.exists():
        raise SystemExit("  network/vault/keys.json est absent : le coffre ne peut pas être déverrouillé sans lui")
    if state["sealed"]:
        key = vault.unprotect(json.loads(KEYS.read_text(encoding="utf-8"))["unsealKey"])
        must(http.post("/v1/sys/unseal", json={"key": key}))
    for _ in range(30):  # le stockage élit son nœud actif juste après le déverrouillage
        if http.get("/v1/sys/health").status_code == 200:
            print("  coffre déverrouillé")
            return
        time.sleep(1)
    raise SystemExit("  le coffre reste verrouillé : docker logs cti-vault")


def configure() -> None:
    if "cti/" not in must(admin("GET", "sys/mounts")).json()["data"]:
        must(admin("POST", "sys/mounts/cti", {"type": "kv", "options": {"version": "2"}}))
    if "fichier/" not in must(admin("GET", "sys/audit")).json()["data"]:
        must(admin("PUT", "sys/audit/fichier", {"type": "file", "options": {"file_path": "/vault/logs/audit.log"}}))
    for entry, space in vault.SPACES.items():
        if f"{entry}/" not in must(admin("GET", "sys/auth")).json()["data"]:
            must(admin("POST", f"sys/auth/{entry}", {"type": "approle"}))
        accessor = must(admin("GET", "sys/auth")).json()["data"][f"{entry}/"]["accessor"]
        must(admin("PUT", f"sys/policies/acl/cti-{space}", {"policy": ORG_POLICY % (space, accessor)}))
    must(admin("PUT", "sys/policies/acl/cti-inscription", {"policy": JOIN_POLICY}))


# ------------------------------------------------------------------ import

def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def secrets_of(role: str, account: dict) -> dict[str, dict]:
    """Clés de l'organisation encore présentes dans des fichiers."""
    folder, found = data_root() / role, {}
    if account.get("privateKey"):
        found["account"] = {"address": account["address"], "privateKey": account["privateKey"]}
    if (folder / "encryption_key.pem").exists():
        found["encryption"] = {"pem": (folder / "encryption_key.pem").read_text(encoding="utf-8")}
    for path in folder.glob("package_keys*.json"):
        found[path.stem] = read_json(path)
    common = ROOT / "network" / "consortium.key"
    if common.exists():
        found["consortium"] = {"key": common.read_text(encoding="utf-8").strip()}
    misp = read_json(ROOT / "network" / "misp" / "agents.json").get(role)
    if misp:
        found["misp"] = misp
    return found


def copy_in(role: str, account: dict) -> int:
    store = vault.open_for(data_root(), role)
    found = secrets_of(role, account)
    for name, data in found.items():
        if name == "account" and Account.from_key(data["privateKey"]).address != account["address"]:
            raise SystemExit(f"  {role} : la clé du fichier ne correspond pas à l'adresse du compte")
        if name.startswith("package_keys"):  # le coffre peut déjà avoir des clés plus récentes
            store.update(name, lambda cur, data=data: {**data, **cur})
        elif name == "misp":                 # régénérée par setup_misp.py : le fichier fait foi
            store.write(name, data)
        else:
            store.update(name, lambda cur, data=data: cur or data)
        stored = store.read(name)
        if any(stored.get(k) != v for k, v in data.items()):
            raise SystemExit(f"  {role} : « {name} » diffère entre le fichier et le coffre, import arrêté")
    if not store.read("account"):
        raise SystemExit(f"  {role} : aucune clé de compte, ni dans un fichier ni dans le coffre")
    return len(found)


def running_agents() -> list[int]:
    def is_open(port: int) -> bool:
        with socket.socket() as s:
            s.settimeout(0.3)
            return s.connect_ex(("127.0.0.1", port)) == 0
    return [p for p in (8099, *range(8100, 8120)) if is_open(p)]


def install() -> None:
    if running_agents():
        raise SystemExit("  arrêtez d'abord les agents (Ctrl+C dans « serve-all ») : ils pourraient écrire des clés pendant l'import")
    if not start()["initialized"]:
        if KEYS.exists():
            raise SystemExit("  network/vault/keys.json existe déjà pour un autre coffre : déplacez-le avant de continuer")
        r = must(http.put("/v1/sys/init", json={"secret_shares": 1, "secret_threshold": 1})).json()
        vault.write_private(KEYS, {"unsealKey": vault.protect(r["keys_base64"][0]), "rootToken": vault.protect(r["root_token"])})
    unseal()
    configure()
    root = data_root()
    accounts = {a["role"]: a for a in load_accounts()}
    founders = set(accounts)
    accounts |= {r: read_json(root / r / "account.json") for r in joined_roles() if r not in accounts}
    active = vault.enabled(root)
    conf = read_json(root / "vault.json")
    if not conf:
        must(admin("POST", f"auth/approle/role/{vault.JOIN_ROLE}", {"token_policies": "cti-inscription", "token_ttl": "10m"}))
        role_id = must(admin("GET", f"auth/approle/role/{vault.JOIN_ROLE}/role-id")).json()["data"]["role_id"]
        secret = must(admin("POST", f"auth/approle/role/{vault.JOIN_ROLE}/secret-id", {})).json()["data"]["secret_id"]
        conf = {"url": URL, "roleId": role_id, "secretId": vault.protect(secret)}
    try:
        vault.write_private(root / "vault.json", conf)  # dès cet instant, les agents lisent le coffre
        for role, account in accounts.items():
            if not (root / role / "vault.json").exists():
                vault.grant(admin, root, role, vault.FOUNDERS if role in founders else vault.JOINED)
            print(f"  {account['name']:<42} {copy_in(role, account)} secrets importés et relus")
    except BaseException:
        if not active:  # import incomplet : les agents continuent avec leurs fichiers
            (root / "vault.json").unlink(missing_ok=True)
        raise
    print("\n  Les agents utiliseront le coffre au prochain lancement. Les fichiers d'origine sont toujours là.")
    print("  À faire maintenant : « setup_vault.py secours », et noter la clé affichée hors de ce PC.")


def show_status() -> None:
    state = status()
    print(f"  coffre {'verrouillé' if state['sealed'] else 'ouvert'} sur {URL}, Vault {state['version']}")
    root = data_root()
    print(f"  utilisé par les agents : {'oui' if vault.enabled(root) else 'non'}")
    if state["sealed"] or not vault.enabled(root):
        return
    for path in sorted(root.glob("*/vault.json")):
        role = path.parent.name
        try:
            ok = vault.open_for(root, role).read("account") is not None
            print(f"  {role:<20} {'clé présente' if ok else 'clé absente'}")
        except vault.VaultError as e:
            print(f"  {role:<20} {e}")


def recovery() -> None:
    print("  Clé de déverrouillage, à noter hors de ce PC (elle ouvre le coffre entier) :\n")
    print("  " + vault.unprotect(json.loads(KEYS.read_text(encoding="utf-8"))["unsealKey"]))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["installer", "ouvrir", "etat", "secours"])
    try:
        {"installer": install, "ouvrir": unseal, "etat": show_status, "secours": recovery}[ap.parse_args().action]()
    except vault.VaultError as e:
        raise SystemExit(f"  {e}") from None


if __name__ == "__main__":
    main()
