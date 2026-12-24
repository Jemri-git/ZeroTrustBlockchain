"""API HTTP locale d'un agent, utilisée par le dashboard de l'organisation.

Les clés (transaction, chiffrement, paquets) restent dans l'agent : le navigateur ne
reçoit jamais de secret. En laboratoire l'API écoute uniquement sur 127.0.0.1.

Chaque route exige un jeton d'un utilisateur de l'organisation et la permission correspondant
à son profil (voir auth.py) : jeton d'accès Keycloak (mode par défaut) ou session locale
(POST /auth/login, mode CTI_AUTH=local). Seules restent publiques : la configuration
d'authentification, l'annuaire du coordinateur et le dépôt d'un dossier d'adhésion, ce dernier
étant authentifié par la signature du compte de l'organisation candidate.
"""
from __future__ import annotations

import logging
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from requests.exceptions import ConnectionError as NodeUnreachable

from .auth import InvalidToken, KeycloakVerifier, LoginLocked, Session, UserStore, WrongOrganisation, can
from .chain import ChainError
from .config import load_settings
from .vault import VaultError
from .crypto import IntegrityError
from .gateway import add_rpc_route
from .nodes import NodeRequired
from .service import Agent, NoKeyYet
from .sources import FeedError, MispError, from_feed, from_misp_event
from .stix_utils import IOC

log = logging.getLogger("ctiagent")


class IOCIn(BaseModel):
    type: Literal["ipv4", "domain", "url", "sha256"]
    value: str = Field(min_length=1, max_length=2048)
    description: str = ""


class PublishIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = ""
    tlp: Literal["CLEAR", "GREEN", "AMBER", "RED"] = "GREEN"
    intelType: str = "indicator"
    observedAt: datetime | None = None
    iocs: list[IOCIn] = Field(min_length=1, max_length=500)


class VoteIn(BaseModel):
    approve: bool
    novel: bool = False


class FeedIn(BaseModel):
    feed: Literal["feodo", "urlhaus"]
    limit: int = Field(10, ge=1, le=200)


class MispIn(BaseModel):
    eventId: str


class LoginIn(BaseModel):
    login: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class DossierIn(BaseModel):
    dossier: dict
    signature: str = Field(min_length=10, max_length=200)


class DecisionIn(BaseModel):
    action: Literal["approve", "reject", "suspend", "reactivate"]
    justification: str = Field("", max_length=2000)
    contributor: bool = True
    reviewer: bool = True
    consumer: bool = True


class MemberVoteIn(BaseModel):
    support: bool


class SignedRequestIn(BaseModel):
    """Demande d'un autre agent, authentifiée par la signature de son compte."""
    at: int
    signature: str = Field(max_length=200)


class SignedRecordIn(BaseModel):
    record: dict
    signature: str = Field(max_length=200)


class NodesIn(BaseModel):
    rpcUrl: str = Field(min_length=8, max_length=200)
    ipfsUrl: str = Field(min_length=8, max_length=200)


class HostIn(BaseModel):
    account: str = Field(min_length=42, max_length=42)


class HostAnswerIn(BaseModel):
    accept: bool


def create_app(role: str | None = None) -> FastAPI:
    agent = Agent(load_settings(role))
    users = UserStore(agent.s.data_dir)
    verifier = (KeycloakVerifier(agent.s.keycloak_url, agent.s.keycloak_realm, agent.s.role)
                if agent.s.auth_mode == "keycloak" else None)
    stop = threading.Event()

    def _token(authorization: str | None) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "connexion requise", headers={"WWW-Authenticate": "Bearer"})
        return authorization.removeprefix("Bearer ").strip()

    def need(permission: str):
        def check(authorization: str | None = Header(None)) -> Session:
            token = _token(authorization)
            if verifier is not None:
                try:
                    session = verifier.verify(token)
                except InvalidToken as e:
                    raise HTTPException(401, str(e), headers={"WWW-Authenticate": "Bearer"})
                except WrongOrganisation as e:
                    raise HTTPException(403, str(e))
            else:
                session = users.session(token)
            if session is None:
                raise HTTPException(401, "session expirée ou invalide", headers={"WWW-Authenticate": "Bearer"})
            if not can(session.profile, permission):
                raise HTTPException(403, f"le profil « {session.profile} » ne permet pas cette action")
            return session
        return Depends(check)

    def watcher():
        while not stop.is_set():
            try:
                agent.nodes.follow_request()  # avant la chaîne : utile même si notre nœud est arrêté
                agent.process_events()
            except Exception as e:  # le service doit survivre à une indisponibilité temporaire
                log.warning("traitement des événements : %s", e)
            stop.wait(2)

    @asynccontextmanager
    async def lifespan(_app):
        t = threading.Thread(target=watcher, daemon=True)
        t.start()
        yield
        stop.set()

    app = FastAPI(title=f"Agent CTI-Chain - {agent.s.name}", lifespan=lifespan)
    # Un dashboard par organisation, chacun sur son port local : on accepte les origines locales,
    # l'accès étant de toute façon soumis à une session.
    app.add_middleware(CORSMiddleware, allow_origin_regex=r"http://(localhost|127\.0\.0\.1):\d+",
                       allow_methods=["*"], allow_headers=["*"])

    @app.exception_handler(ChainError)
    async def _chain_err(_req, exc: ChainError):
        return JSONResponse(status_code=409, content={"error": "contract", "detail": str(exc)})

    @app.exception_handler(IntegrityError)
    async def _integrity(_req, exc: IntegrityError):
        return JSONResponse(status_code=422, content={"error": "integrity", "detail": str(exc)})

    @app.exception_handler(PermissionError)
    async def _forbidden(_req, exc: PermissionError):
        return JSONResponse(status_code=403, content={"error": "forbidden", "detail": str(exc)})

    @app.exception_handler(ValueError)
    async def _invalid(_req, exc: ValueError):
        return JSONResponse(status_code=400, content={"error": "invalid", "detail": str(exc)})

    @app.exception_handler(NodeRequired)
    async def _node_required(_req, exc: NodeRequired):
        return JSONResponse(status_code=409, content={"error": "node", "detail": str(exc)})

    @app.exception_handler(NodeUnreachable)
    async def _node_down(_req, _exc: NodeUnreachable):
        return JSONResponse(status_code=503, content={"error": "node-down",
                            "detail": f"le nœud Besu utilisé par votre organisation ne répond pas ({agent.s.rpc_url})"})

    @app.exception_handler(VaultError)
    async def _vault(_req, exc: VaultError):
        return JSONResponse(status_code=503, content={"error": "vault", "detail": str(exc)})

    @app.exception_handler(NoKeyYet)
    async def _nokey(_req, exc: NoKeyYet):
        return JSONResponse(status_code=425, content={"error": "no-key", "detail": str(exc)})

    @app.get("/auth/config")
    def auth_config():
        """Mode d'authentification de cet agent, lu par le dashboard avant la connexion."""
        cfg = {"mode": agent.s.auth_mode, "organization": agent.s.role, "name": agent.s.name}
        if verifier is not None:
            cfg.update(keycloakUrl=agent.s.keycloak_url, realm=agent.s.keycloak_realm, clientId="cti-dashboard")
        return cfg

    @app.post("/auth/login")
    def login(body: LoginIn):
        if verifier is not None:
            raise HTTPException(400, "cet agent utilise Keycloak : connectez-vous par le dashboard")
        try:
            result = users.login(body.login, body.password)
        except LoginLocked as e:
            raise HTTPException(429, str(e))
        if result is None:
            raise HTTPException(401, "identifiant ou mot de passe incorrect")
        token, session = result
        log.info("connexion de %s (%s)", session.login, session.profile)
        return {"token": token, **me(session), "expiresAt": int(session.expires)}

    @app.post("/auth/logout")
    def logout(authorization: str | None = Header(None)):
        if verifier is None:  # avec Keycloak, la déconnexion se fait auprès de Keycloak
            users.logout(_token(authorization))
        return {"ok": True}

    def me(session: Session) -> dict:
        return {"login": session.login, "profile": session.profile, "organization": agent.s.name,
                "permissions": sorted(p for p in ("read", "publish", "review", "misp", "access", "revoke", "membership", "node")
                                      if can(session.profile, p))}

    @app.get("/auth/me")
    def whoami(session: Session = need("read")):
        return me(session)

    @app.get("/status")
    def status(_: Session = need("read")):
        return {"profile": agent.profile(), "block": agent.chain.w3.eth.block_number,
                "ipfs": agent.ipfs.is_up(), "contracts": {k: v.address for k, v in agent.chain.c.items()},
                "misp": bool(agent.s.misp_url), "node": agent.nodes.state()}

    # ---- adhésion (agent du coordinateur) -------------------------------------------------
    # POST /organizations est appelé par une organisation candidate : le dossier est authentifié
    # par la signature de son compte et par l'empreinte inscrite sur la chaîne. Les autres routes
    # sont des actions d'administration locales du coordinateur.

    @app.post("/organizations")
    def submit_dossier(body: DossierIn):
        return agent.receive_dossier(body.dossier, body.signature)

    @app.get("/organizations")
    def organizations(_: Session = need("read")):
        return {"foundingOpen": agent.founding_open, "organizations": agent.organizations()}

    # Appelé par l'agent d'un membre, authentifié par la signature de son compte
    @app.post("/organizations/votes")
    def ballots_for(body: SignedRequestIn):
        return agent.ballots_for(body.at, body.signature)

    @app.get("/membership/votes")
    def open_votes(_: Session = need("read")):
        return agent.open_votes()

    @app.post("/membership/votes/{account}")
    def vote_on_member(account: str, body: MemberVoteIn, _: Session = need("membership")):
        return agent.vote_on_member(account, body.support)

    @app.get("/organizations/history")
    def membership_history(_: Session = need("read")):
        return agent.membership_history()

    @app.patch("/organizations/{account}")
    def decide(account: str, body: DecisionIn, _: Session = need("membership")):
        if body.action in ("reject", "suspend") and not body.justification.strip():
            raise HTTPException(400, "une justification est requise pour un refus ou une suspension")
        return agent.decide(account, body.action, body.justification, contributor=body.contributor,
                            reviewer=body.reviewer, consumer=body.consumer)

    # ---- nœuds des organisations ------------------------------------------------------------
    # Chez le coordinateur : appelées par l'agent d'un membre actif, qui signe sa demande

    @app.post("/organizations/kit")
    def connection_kit(body: SignedRequestIn):
        return agent.registry.kit(body.at, body.signature)

    @app.post("/organizations/hosts")
    def possible_hosts(body: SignedRequestIn):
        return agent.registry.hosts(body.at, body.signature)

    @app.post("/organizations/nodes")
    def register_nodes(body: SignedRecordIn):
        return agent.registry.associate(body.record, body.signature)

    # Chez un membre hébergeur : appelées par l'agent de l'organisation qui demande l'hébergement

    @app.post("/hosting/requests")
    def hosting_request(body: SignedRecordIn):
        return agent.nodes.receive_request(body.record, body.signature)

    @app.post("/hosting/status")
    def hosting_status(body: SignedRecordIn):
        return agent.nodes.request_status(body.record, body.signature)

    # Onglet « Mon nœud » du dashboard

    @app.get("/node")
    def node(_: Session = need("read")):
        return agent.nodes.view()

    @app.get("/node/kit")
    def node_kit(_: Session = need("node")):
        return Response(agent.nodes.kit(), media_type="application/zip")

    @app.post("/node")
    def associate_node(body: NodesIn, _: Session = need("node")):
        return agent.nodes.associate(body.rpcUrl, body.ipfsUrl)

    @app.get("/node/hosts")
    def hosts(_: Session = need("node")):
        return agent.nodes.hosts()

    @app.post("/node/host")
    def ask_host(body: HostIn, _: Session = need("node")):
        return agent.nodes.ask_host(body.account)

    @app.post("/hosting/{account}")
    def answer_guest(account: str, body: HostAnswerIn, _: Session = need("node")):
        return agent.nodes.answer(account, body.accept)

    @app.post("/organizations/nodes/test")
    def node_test(body: SignedRequestIn):
        return agent.registry.test_file(body.at, body.signature)

    # Vue consortium du dashboard : annuaire du coordinateur et lecture de la chaîne par notre nœud

    @app.get("/directory")
    def directory():
        return agent.directory() if agent.is_coordinator else agent.nodes.directory()

    add_rpc_route(app, lambda: agent.s.rpc_url)

    @app.get("/intel")
    def catalog(_: Session = need("read")):
        return agent.catalog()

    @app.get("/intel/{intel_id}/content")
    def content(intel_id: int, _: Session = need("read")):
        return agent.fetch(intel_id)

    @app.post("/intel")
    def publish(body: PublishIn, _: Session = need("publish")):
        try:
            return agent.publish([IOC(i.type, i.value, i.description) for i in body.iocs], tlp=body.tlp,
                                 title=body.title, description=body.description, intel_type=body.intelType,
                                 observed_at=body.observedAt)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/intel/{intel_id}/vote")
    def vote(intel_id: int, body: VoteIn, _: Session = need("review")):
        return agent.vote(intel_id, body.approve, body.novel)

    @app.post("/intel/{intel_id}/finalize")
    def finalize(intel_id: int, _: Session = need("review")):
        agent.finalize(intel_id)
        return {"status": agent.chain.intel(intel_id)["status"]}

    @app.post("/intel/{intel_id}/access")
    def access(intel_id: int, _: Session = need("access")):
        return agent.request_access(intel_id)

    @app.post("/intel/{intel_id}/revoke")
    def revoke(intel_id: int, _: Session = need("revoke")):
        agent.revoke(intel_id)
        return {"status": agent.chain.intel(intel_id)["status"]}

    @app.get("/intel/{intel_id}/export")
    def export(intel_id: int, fmt: Literal["stix", "wazuh", "txt"] = "stix", _: Session = need("read")):
        return agent.export(intel_id, fmt)

    @app.post("/intel/{intel_id}/misp")
    def to_misp(intel_id: int, _: Session = need("misp")):
        try:
            return agent.import_to_misp(intel_id)
        except MispError as e:
            raise HTTPException(400, str(e))

    @app.post("/sources/feed")
    def feed(body: FeedIn, _: Session = need("publish")):
        try:
            iocs = from_feed(body.feed, body.limit, auth_key=agent.s.abusech_key)
        except FeedError as e:
            raise HTTPException(502, f"flux indisponible : {e}")
        return {"iocs": [i.__dict__ for i in iocs]}

    @app.post("/sources/misp")
    def misp(body: MispIn, _: Session = need("publish")):
        if not (agent.s.misp_url and agent.s.misp_key):
            raise HTTPException(400, "cette organisation n'a pas d'instance MISP configurée")
        try:
            title, iocs, tlp = from_misp_event(agent.s.misp_url, agent.s.misp_key, body.eventId)
        except MispError as e:
            raise HTTPException(400, str(e))
        return {"title": title, "iocs": [i.__dict__ for i in iocs], "tlp": tlp}

    app.state.agent = agent
    return app
