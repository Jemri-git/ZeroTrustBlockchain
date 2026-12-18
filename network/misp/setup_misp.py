"""Démarre les deux instances MISP (Banque et Hôpital) et y relie les agents CTI-Chain.

Étapes :
  1. secrets aléatoires -> network/misp/.env (hors dépôt, conservés d'une fois sur l'autre)
  2. démarrage des conteneurs (docker compose)
  3. dans chaque MISP : étiquettes TLP et « cti-chain », et un compte technique pour l'agent
  4. URL et clé d'API de ce compte -> network/misp/agents.json (hors dépôt), lu par les agents

Usage :  agent/.venv/Scripts/python network/misp/setup_misp.py
Le script peut être relancé : il réutilise ce qui existe déjà.
"""
from __future__ import annotations

import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
ENV_FILE, AGENTS_FILE = HERE / ".env", HERE / "agents.json"
INSTANCES = {
    "bank": ("http://127.0.0.1:8091", "agent@banque.example"),
    "hospital": ("http://127.0.0.1:8092", "agent@hopital.example"),
}
TAGS = {"tlp:clear": "#FFFFFF", "tlp:green": "#33FF00", "tlp:amber": "#FFC000", "tlp:red": "#FF2B2B", "cti-chain": "#1D4ED8"}
ROLE = "Publisher"  # crée et publie des événements, sans droits d'administration


def load_env() -> dict[str, str]:
    if not ENV_FILE.exists():
        values = {k: secrets.token_hex(16) for k in ("MISP_DB_ROOT_PASSWORD", "MISP_DB_PASSWORD", "MISP_REDIS_PASSWORD")}
        for org in INSTANCES:
            # MISP exige 12 caractères avec majuscule, minuscule et chiffre ou symbole
            values[f"MISP_{org.upper()}_ADMIN_PASSWORD"] = "Aa1-" + secrets.token_urlsafe(15)
            values[f"MISP_{org.upper()}_ADMIN_KEY"] = secrets.token_hex(20)
        ENV_FILE.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
    return dict(line.split("=", 1) for line in ENV_FILE.read_text(encoding="utf-8").split())


def client(url: str, key: str) -> httpx.Client:
    return httpx.Client(base_url=url, timeout=60, headers={"Authorization": key, "Accept": "application/json"})


def wait_ready(api: httpx.Client, org: str, minutes: int = 5) -> None:
    """Attend que l'API réponde (docker compose a déjà attendu la création de la base)."""
    end = time.time() + minutes * 60
    while time.time() < end:
        try:
            if api.get("/servers/getVersion").status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(5)
    sys.exit(f"MISP {org} ne répond pas après {minutes} min : docker logs cti-misp-{org}")


def check(resp: httpx.Response) -> dict | list:
    if resp.status_code >= 400:
        sys.exit(f"MISP a refusé {resp.request.url.path} (HTTP {resp.status_code}) : {resp.text[:300]}")
    return resp.json()


def configure(api: httpx.Client, url: str, email: str, known_key: str | None) -> str:
    """Crée les étiquettes et le compte de l'agent ; retourne la clé d'API de ce compte."""
    existing = {t["name"] for t in check(api.get("/tags/index"))["Tag"]}
    for name, colour in TAGS.items():
        if name not in existing:
            check(api.post("/tags/add", json={"name": name, "colour": colour, "exportable": True}))

    if known_key:
        with client(url, known_key) as agent:
            if agent.get("/users/view/me").status_code == 200:
                return known_key
    users = {u["User"]["email"]: u["User"]["id"] for u in check(api.get("/admin/users/index"))}
    if email not in users:
        role_id = next(r["Role"]["id"] for r in check(api.get("/roles/index")) if r["Role"]["name"] == ROLE)
        org_id = check(api.get("/users/view/me"))["User"]["org_id"]
        created = check(api.post("/admin/users/add", json={
            "email": email, "org_id": org_id, "role_id": role_id, "password": "Aa1-" + secrets.token_urlsafe(24),
            "change_pw": False, "termsaccepted": True, "autoalert": False, "contactalert": False,
        }))
        users[email] = created["User"]["id"]
    key = check(api.post(f"/auth_keys/add/{users[email]}", json={"comment": "agent CTI-Chain"}))
    return key["AuthKey"]["authkey_raw"]


def main() -> None:
    env = load_env()
    agents = json.loads(AGENTS_FILE.read_text(encoding="utf-8")) if AGENTS_FILE.exists() else {}
    for org, (url, email) in INSTANCES.items():
        # L'une après l'autre : l'initialisation d'un MISP occupe beaucoup le processeur et la base
        print(f"Démarrage de MISP {org} (10 à 15 min la première fois)...", flush=True)
        subprocess.run(["docker", "compose", "-f", str(HERE / "docker-compose.yml"), "up", "-d", f"misp-{org}-web"], check=True)
        with client(url, env[f"MISP_{org.upper()}_ADMIN_KEY"]) as api:
            wait_ready(api, org)
            key = configure(api, url, email, agents.get(org, {}).get("key"))
        agents[org] = {"url": url, "key": key}
        AGENTS_FILE.write_text(json.dumps(agents, indent=2), encoding="utf-8")
        print(f"  MISP {org:<9} {url}  prêt (compte de l'agent : {email})")
    print("Relancez les agents pour qu'ils prennent en compte MISP. Mots de passe admin : network/misp/.env")


if __name__ == "__main__":
    main()
