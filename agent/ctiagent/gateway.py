"""Passerelle du consortium : seul service ouvert aux organisations qui sont sur une autre machine.

Elle écoute sur 127.0.0.1 ; network/vpn.py la rend joignable dans le réseau privé Tailscale, et là seulement.
Elle ne laisse passer que :
  - GET  /consortium : adresses et interfaces des contrats (aucun secret) ;
  - les échanges entre agents, déjà protégés par la signature du compte de l'organisation ;
  - POST /rpc : lecture de la blockchain et envoi de transactions déjà signées.
Les routes d'administration, la connexion des utilisateurs et l'API complète des nœuds restent locales.
"""
from __future__ import annotations

import json

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response

from .config import load_settings

GATEWAY_PORT = 8098
MAX_BODY = 256 * 1024
FORWARDED = {("GET", "/directory"), ("POST", "/organizations"), ("POST", "/organizations/votes"),
             ("POST", "/organizations/kit"), ("POST", "/organizations/hosts"), ("POST", "/organizations/nodes"),
             ("POST", "/organizations/nodes/test")}
RPC_METHODS = {
    "eth_blockNumber", "eth_call", "eth_chainId", "eth_estimateGas", "eth_feeHistory", "eth_gasPrice", "eth_getBalance",
    "eth_getBlockByHash", "eth_getBlockByNumber", "eth_getCode", "eth_getLogs", "eth_getTransactionByHash",
    "eth_getTransactionCount", "eth_getTransactionReceipt", "eth_maxPriorityFeePerGas", "eth_sendRawTransaction",
    "net_peerCount", "net_version", "qbft_getValidatorsByBlockNumber", "web3_clientVersion",
}


def check_rpc(body: bytes) -> None:
    """Refuse toute méthode hors de la liste, y compris dans un lot."""
    try:
        data = json.loads(body)
    except ValueError:
        raise HTTPException(400, "requête illisible") from None
    calls = data if isinstance(data, list) else [data]
    if not calls or len(calls) > 100:
        raise HTTPException(400, "lot de requêtes invalide")
    for c in calls:
        if not isinstance(c, dict) or c.get("method") not in RPC_METHODS:
            raise HTTPException(403, "méthode non autorisée")


async def read_body(request: Request) -> bytes:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "requête trop volumineuse")
    return body


def add_rpc_route(app: FastAPI, node_url) -> None:
    """Ajoute POST /rpc, relayé vers le nœud Besu indiqué par node_url()."""
    http = httpx.AsyncClient(timeout=60, limits=httpx.Limits(max_connections=8))

    @app.post("/rpc")
    async def rpc(request: Request):
        body = await read_body(request)
        check_rpc(body)
        try:
            r = await http.post(node_url(), content=body, headers={"Content-Type": "application/json"})
        except httpx.HTTPError:
            raise HTTPException(503, "le nœud Besu ne répond pas") from None
        return Response(r.content, r.status_code, media_type="application/json")


def create_gateway() -> FastAPI:
    s = load_settings("admin", secrets=False)
    app = FastAPI(title="CTI-Chain - passerelle", docs_url=None, redoc_url=None, openapi_url=None)
    http = httpx.AsyncClient(base_url=s.coordinator_url, timeout=60)
    add_rpc_route(app, lambda: s.rpc_url)

    @app.get("/consortium")
    def consortium():
        return json.loads(s.deployment_file.read_text(encoding="utf-8"))

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    async def forward(path: str, request: Request):
        if (request.method, f"/{path}") not in FORWARDED:
            raise HTTPException(404, "adresse inconnue")
        body = await read_body(request)
        try:
            r = await http.request(request.method, f"/{path}", content=body, headers={"Content-Type": "application/json"})
        except httpx.HTTPError:
            raise HTTPException(503, "l'agent du coordinateur ne répond pas") from None
        return Response(r.content, r.status_code, media_type="application/json")

    return app


def serve_gateway() -> None:
    import uvicorn

    uvicorn.run(create_gateway(), host="127.0.0.1", port=GATEWAY_PORT, log_level="info")
