"""Adhésion d'une nouvelle organisation : fonctions communes à la commande « join » et au
service d'inscription utilisé par le formulaire « Rejoindre le consortium » du dashboard.

Le service représente, en laboratoire, le poste de l'organisation candidate. Il n'écoute que sur
127.0.0.1 et crée la clé privée dans agent/data/<role>/ : elle n'est jamais transmise au
coordinateur, qui ne reçoit que le dossier signé. En déploiement réel, chaque candidate ferait
tourner ce service chez elle, et son compte utilisateur serait créé par l'administrateur Keycloak.
"""
from __future__ import annotations

import importlib.util
import json
import logging
import re
import socket
import subprocess
import sys
import threading
import time
import unicodedata

import httpx
from eth_account import Account
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .auth import UserStore
from . import vault
from .config import DEFAULT_IPFS, DEFAULT_PORTS, DEFAULT_RPC, ROOT, auth_mode, data_root, gateway_url, joined_roles, load_accounts, load_settings
from .service import Agent

log = logging.getLogger("ctiagent")

WELCOME_PORT = 8099
FIRST_PORT, LAST_PORT = 8106, 8199
ROLE_RE = re.compile(r"[a-z][a-z0-9-]{1,30}")
MAX_REQUESTS, WINDOW = 5, 600  # demandes acceptées par période (secondes)


def _plain(text: str) -> str:
    """Sans accents ni casse, pour comparer deux noms."""
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", text).strip("-")


def used_ports(except_role: str | None = None) -> set[int]:
    return {load_settings(r, secrets=False).port for r in joined_roles() if r != except_role} | set(DEFAULT_PORTS.values())


def register(role: str, name: str, contact: str, port: int, rpc_url: str | None = None) -> tuple[Agent, dict]:
    """Crée le compte (s'il n'existe pas) et inscrit la demande sur la chaîne.

    Retourne l'agent et le dossier signé, à transmettre ensuite au coordinateur.
    """
    if not ROLE_RE.fullmatch(role):
        raise ValueError("identifiant : lettres minuscules, chiffres et tirets (ex. acme)")
    if role in {a["role"] for a in load_accounts()}:
        raise ValueError(f"{role} est un compte de démonstration : choisissez un autre identifiant")
    if port in used_ports(role):
        raise ValueError(f"port {port} déjà utilisé par un autre agent")
    acct_file = data_root() / role / "account.json"
    if not acct_file.exists():
        acct_file.parent.mkdir(parents=True, exist_ok=True)
        acct = Account.create()
        gateway = gateway_url()
        entry = f"{gateway}/rpc" if gateway else DEFAULT_RPC["bank"]
        ipfs = f"http://127.0.0.1:{port - 3000}" if gateway else DEFAULT_IPFS["bank"]  # celui du kit
        secret = {"privateKey": "0x" + acct.key.hex().removeprefix("0x")}
        if vault.enabled(data_root()):  # la clé ne passe jamais par un fichier
            vault.grant_new(data_root(), role)
            vault.open_for(data_root(), role).write("account", {"address": acct.address, **secret})
            secret = {}
        acct_file.write_text(json.dumps({
            "role": role, "name": name, "address": acct.address, **secret,
            "port": port, "rpcUrl": rpc_url or entry, "ipfsUrl": ipfs,
        }, indent=2, ensure_ascii=False), encoding="utf-8")
    agent = Agent(load_settings(role))
    dossier, signature = agent.request_membership(
        contact, None if agent.s.remote else f"http://127.0.0.1:{port}")  # agent joignable de sa machine seulement
    return agent, {"dossier": dossier, "signature": signature}


# ------------------------------------------------------------------ utilisateur de l'organisation

def _keycloak_admin():
    spec = importlib.util.spec_from_file_location("setup_keycloak", ROOT / "network" / "setup_keycloak.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        httpx.get(f"{module.KC}/realms/{module.REALM}", timeout=5).raise_for_status()
        admin = module.Admin()
    except (httpx.HTTPError, SystemExit):
        raise HTTPException(503, "Keycloak est injoignable : le compte ne peut pas être créé") from None
    admin.ensure_profile_attribute()
    return admin


class Users:
    """Création du premier compte (profil responsable), dans Keycloak ou dans l'agent en mode local."""

    def __init__(self, role: str, name: str):
        self.role, self.name = role, name
        self.local = auth_mode() == "local"
        self.kc = None if self.local else _keycloak_admin()

    def create(self, login: str, password: str) -> None:
        if self.local:
            path = data_root() / self.role
            path.mkdir(parents=True, exist_ok=True)
            UserStore(path).add(login, "responsable", password)
            return
        if self.kc.user_id(login):
            raise HTTPException(409, "cet identifiant de connexion est déjà pris")
        try:
            self.kc.upsert_user(login, self.role, self.name, "responsable", password)
        except httpx.HTTPStatusError as e:
            self.remove(login)
            detail = e.response.json().get("error_description") or e.response.json().get("errorMessage")
            raise HTTPException(400, f"compte refusé par Keycloak : {detail or 'identifiant ou mot de passe invalide'}") from None

    def remove(self, login: str) -> None:
        if self.local:
            UserStore(data_root() / self.role).remove(login)
        else:
            self.kc.remove_user(login)


# ------------------------------------------------------------------ service d'inscription

class JoinIn(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    contact: str = Field(max_length=120, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    login: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,39}$")
    password: str = Field(min_length=10, max_length=128)


def create_welcome_app(spawn=None) -> FastAPI:
    """spawn(role) démarre l'agent de l'organisation ; remplaçable dans les tests."""
    app = FastAPI(title="CTI-Chain - inscription")
    app.add_middleware(CORSMiddleware, allow_origin_regex=r"http://(localhost|127\.0\.0\.1):\d+",
                       allow_methods=["*"], allow_headers=["*"])
    lock = threading.Lock()
    recent: list[float] = []

    def start_agent(role: str) -> None:
        subprocess.Popen([sys.executable, "-m", "ctiagent", "serve", "--role", role])

    spawn = spawn or start_agent

    def wait_agent(port: int, seconds: int = 30) -> bool:
        for _ in range(seconds * 2):
            try:
                if httpx.get(f"http://127.0.0.1:{port}/auth/config", timeout=2).status_code == 200:
                    return True
            except httpx.HTTPError:
                pass
            time.sleep(0.5)
        return False

    @app.get("/agents")
    def agents():
        """Agents des organisations inscrites, même en attente : sert à orienter l'utilisateur
        vers son agent après la connexion. Les noms ne sont pas diffusés."""
        return [{"port": load_settings(r, secrets=False).port} for r in joined_roles()]

    @app.get("/mode")
    def mode():
        """Consortium sur une autre machine : cette machine ne sert qu'une organisation, ouverte directement."""
        roles = joined_roles() if gateway_url() else []
        return {"remote": gateway_url() is not None, "port": load_settings(roles[0], secrets=False).port if roles else None}

    @app.post("/join", status_code=201)
    def join(body: JoinIn):
        name = " ".join(body.name.split())
        role = _plain(name)[:31].strip("-")
        if not ROLE_RE.fullmatch(role):
            raise HTTPException(400, "le nom doit commencer par une lettre et contenir au moins deux caractères")
        if gateway_url() and joined_roles():
            raise HTTPException(409, "une organisation est déjà inscrite sur cette machine")
        with lock:  # une inscription à la fois : identifiant et port sont réservés ici
            now = time.time()
            recent[:] = [t for t in recent if now - t < WINDOW]
            if len(recent) >= MAX_REQUESTS:
                raise HTTPException(429, "trop de demandes récentes : réessayez dans quelques minutes")
            taken = {a["role"] for a in load_accounts()} | set(joined_roles())
            names = {_plain(a["name"]) for a in load_accounts()} | {_plain(load_settings(r, secrets=False).name) for r in joined_roles()}
            if role in taken or _plain(name) in names:
                raise HTTPException(409, "une organisation porte déjà ce nom")
            try:
                coordinator = gateway_url() or load_settings("admin", secrets=False).coordinator_url
                r = httpx.get(f"{coordinator}/directory", timeout=20).raise_for_status()
                members = {_plain(e["name"]) for e in r.json()}
            except (httpx.HTTPError, ValueError):
                raise HTTPException(503, "l'agent du coordinateur est injoignable : réessayez plus tard") from None
            if _plain(name) in members:
                raise HTTPException(409, "une organisation porte déjà ce nom")
            busy = used_ports()
            port = next((p for p in range(FIRST_PORT, LAST_PORT) if p not in busy and _is_free(p)), None)
            if port is None:
                raise HTTPException(503, "aucun port libre pour un nouvel agent")

            users = Users(role, name)
            try:
                users.create(body.login, body.password)
            except ValueError as e:
                raise HTTPException(400, str(e)) from None
            try:
                agent, signed = register(role, name, body.contact, port)
                agent.send_dossier(**signed)
            except Exception as e:  # rien ne doit rester à moitié créé
                log.warning("inscription de %s interrompue : %s", role, e)
                users.remove(body.login)
                _set_aside(role)
                raise HTTPException(502, f"la demande n'a pas pu être enregistrée : {e}") from None
            recent.append(now)
        spawn(role)
        return {"name": name, "login": body.login, "port": port, "orgId": signed["dossier"]["orgId"],
                "status": "Pending", "agentReady": wait_agent(port)}

    return app


def _is_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _set_aside(role: str) -> None:
    """Met de côté (sans les détruire) les clés d'une inscription inachevée, pour permettre un nouvel essai.

    Si la demande avait déjà atteint la chaîne, elle y reste sans dossier : le coordinateur la refuse.
    """
    stamp = int(time.time())
    for name in ("account.json", "dossier.json", "encryption_key.pem"):
        path = data_root() / role / name
        if path.exists():
            path.rename(path.with_name(f"abandonne-{stamp}-{name}"))


def serve_welcome() -> None:
    import uvicorn

    uvicorn.run(create_welcome_app(), host="127.0.0.1", port=WELCOME_PORT, log_level="info")
