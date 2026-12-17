"""Client minimal de l'API HTTP de Kubo (IPFS). Le nœud ne stocke que des paquets chiffrés."""
from __future__ import annotations

import httpx


class IPFSClient:
    def __init__(self, api_url: str = "http://127.0.0.1:5001", timeout: float = 30.0):
        self.api = api_url.rstrip("/") + "/api/v0"
        self.timeout = timeout
        # Connexion réutilisée : créer un client httpx à chaque appel coûte ~0,9 s sous Windows.
        self._http = httpx.Client(timeout=timeout)

    def add(self, data: bytes) -> str:
        r = self._http.post(
            f"{self.api}/add",
            params={"cid-version": 1, "pin": "true"},
            files={"file": ("package.bin", data, "application/octet-stream")},
        )
        r.raise_for_status()
        return r.json()["Hash"]

    def cat(self, cid: str) -> bytes:
        r = self._http.post(f"{self.api}/cat", params={"arg": cid})
        r.raise_for_status()
        return r.content

    def is_up(self) -> bool:
        try:
            return self._http.post(f"{self.api}/id", timeout=3).status_code == 200
        except httpx.HTTPError:
            return False
