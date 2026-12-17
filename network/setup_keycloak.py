"""Keycloak du laboratoire : mot de passe administrateur, profil utilisateur et utilisateurs.

  python network/setup_keycloak.py env          crée le mot de passe admin dans network/.env (avant docker compose)
  python network/setup_keycloak.py demo-users   utilisateurs lecteur / analyste / responsable de chaque organisation
  python network/setup_keycloak.py add-user --org acme --login alice --profile analyste
  python network/setup_keycloak.py remove-user --login alice

Chaque utilisateur porte l'attribut « cti_org » (l'organisation dont il peut utiliser l'agent)
et un rôle de realm (son profil). Les mots de passe de démonstration sont aléatoires et écrits
dans agent/data/demo-credentials.txt (hors dépôt), jamais affichés. À lancer avec le Python de
l'agent (httpx) : agent\\.venv\\Scripts\\python network\\setup_keycloak.py ...
"""
from __future__ import annotations

import argparse
import getpass
import json
import secrets
import sys
import time
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ENV = HERE / ".env"
KC = "http://127.0.0.1:8080"
REALM = "cti-chain"
PROFILES = ("lecteur", "analyste", "responsable")


# ------------------------------------------------------------------ .env

def read_env() -> dict:
    if not ENV.exists():
        raise SystemExit("network/.env absent : lancez d'abord network/setup_network.py")
    return dict(line.split("=", 1) for line in ENV.read_text(encoding="utf-8").splitlines() if "=" in line)


def ensure_env() -> None:
    if "KEYCLOAK_ADMIN_PASSWORD" not in read_env():
        with ENV.open("a", encoding="utf-8") as f:
            f.write(f"KEYCLOAK_ADMIN_PASSWORD={secrets.token_urlsafe(18)}\n")
        print("  mot de passe administrateur Keycloak ajouté à network/.env")
    else:
        print("  network/.env contient déjà le mot de passe administrateur Keycloak")


# ------------------------------------------------------------------ API d'administration

class Admin:
    def __init__(self):
        password = read_env().get("KEYCLOAK_ADMIN_PASSWORD")
        if not password:
            raise SystemExit("mot de passe admin absent : python network/setup_keycloak.py env")
        for _ in range(60):  # Keycloak met ~20 s à démarrer
            try:
                r = httpx.post(f"{KC}/realms/master/protocol/openid-connect/token", timeout=5,
                               data={"grant_type": "password", "client_id": "admin-cli",
                                     "username": "admin", "password": password})
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(2)
        else:
            raise SystemExit(f"Keycloak injoignable sur {KC} (docker compose -f network/docker-compose.yml up -d)")
        self.http = httpx.Client(base_url=f"{KC}/admin/realms/{REALM}", timeout=15,
                                 headers={"Authorization": f"Bearer {r.json()['access_token']}"})

    def ensure_profile_attribute(self) -> None:
        """Déclare l'attribut cti_org (lisible et modifiable par l'administrateur seulement)."""
        profile = self.http.get("/users/profile").raise_for_status().json()
        if not any(a["name"] == "cti_org" for a in profile["attributes"]):
            profile["attributes"].append({
                "name": "cti_org", "displayName": "Organisation CTI-Chain", "multivalued": False,
                "permissions": {"view": ["admin"], "edit": ["admin"]},
            })
            self.http.put("/users/profile", json=profile).raise_for_status()

    def user_id(self, login: str) -> str | None:
        found = self.http.get("/users", params={"username": login, "exact": "true"}).raise_for_status().json()
        return found[0]["id"] if found else None

    def upsert_user(self, login: str, org: str, org_name: str, profile: str, password: str) -> None:
        # prénom / nom : Keycloak refuse certains caractères (parenthèses…) ; le nom complet de
        # l'organisation n'est pas nécessaire ici, l'annuaire du coordinateur le fournit
        body = {"username": login, "enabled": True, "firstName": profile, "lastName": org,
                "email": f"{login}@cti-chain.local", "emailVerified": True, "requiredActions": [],
                "attributes": {"cti_org": [org]}}
        uid = self.user_id(login)
        if uid is None:
            self.http.post("/users", json=body).raise_for_status()
            uid = self.user_id(login)
        else:
            self.http.put(f"/users/{uid}", json=body).raise_for_status()
        self.http.put(f"/users/{uid}/reset-password",
                      json={"type": "password", "value": password, "temporary": False}).raise_for_status()
        # un seul profil par utilisateur
        current = self.http.get(f"/users/{uid}/role-mappings/realm").raise_for_status().json()
        stale = [r for r in current if r["name"] in PROFILES and r["name"] != profile]
        if stale:
            self.http.request("DELETE", f"/users/{uid}/role-mappings/realm", json=stale).raise_for_status()
        role = self.http.get(f"/roles/{profile}").raise_for_status().json()
        self.http.post(f"/users/{uid}/role-mappings/realm", json=[role]).raise_for_status()

    def remove_user(self, login: str) -> bool:
        uid = self.user_id(login)
        if uid:
            self.http.delete(f"/users/{uid}").raise_for_status()
        return uid is not None


# ------------------------------------------------------------------ organisations connues

def organisations() -> list[tuple[str, str]]:
    """(identifiant, nom) : coordinateur, organisations de démonstration et inscrites avec join."""
    accounts = json.loads((HERE / "accounts.json").read_text(encoding="utf-8"))
    orgs = [(a["role"], a["name"]) for a in accounts]
    for f in sorted((ROOT / "agent" / "data").glob("*/account.json")):
        a = json.loads(f.read_text(encoding="utf-8"))
        orgs.append((f.parent.name, a["name"]))
    return orgs


def demo_users() -> None:
    admin = Admin()
    admin.ensure_profile_attribute()
    lines = ["# Utilisateurs Keycloak de démonstration (laboratoire uniquement, à ne pas diffuser)",
             f"# Connexion par le dashboard ; console d'administration : {KC}/admin", ""]
    for org, name in organisations():
        lines.append(f"[{name}]")
        for profile in PROFILES:
            login, pw = f"{org}.{profile}", secrets.token_urlsafe(12)
            admin.upsert_user(login, org, name, profile, pw)
            lines.append(f"  {login:<26} {pw}")
        lines.append("")
    out = ROOT / "agent" / "data" / "demo-credentials.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"  utilisateurs créés dans Keycloak ; identifiants dans {out}")


def main() -> None:
    ap = argparse.ArgumentParser(prog="setup_keycloak")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("env")
    sub.add_parser("demo-users")
    a = sub.add_parser("add-user")
    a.add_argument("--org", required=True, help="admin, bank, hospital… ou l'identifiant choisi avec join")
    a.add_argument("--login", required=True)
    a.add_argument("--profile", required=True, choices=PROFILES)
    r = sub.add_parser("remove-user")
    r.add_argument("--login", required=True)
    args = ap.parse_args()

    if args.cmd == "env":
        ensure_env()
    elif args.cmd == "demo-users":
        demo_users()
    elif args.cmd == "add-user":
        names = dict(organisations())
        if args.org not in names:
            raise SystemExit(f"organisation inconnue : {args.org} (connues : {', '.join(names)})")
        if sys.stdin.isatty():
            pw = getpass.getpass("Mot de passe : ")
            if pw != getpass.getpass("Confirmation : "):
                raise SystemExit("les deux saisies diffèrent")
        else:
            pw = sys.stdin.readline().rstrip("\r\n")
        admin = Admin()
        admin.ensure_profile_attribute()
        try:
            admin.upsert_user(args.login, args.org, names[args.org], args.profile, pw)
        except httpx.HTTPStatusError as e:
            raise SystemExit(f"refusé par Keycloak : {e.response.text}")
        print(f"  {args.login} ({args.profile}, {names[args.org]}) enregistré dans Keycloak")
    else:
        print("  supprimé" if Admin().remove_user(args.login) else "  utilisateur inconnu")


if __name__ == "__main__":
    main()
