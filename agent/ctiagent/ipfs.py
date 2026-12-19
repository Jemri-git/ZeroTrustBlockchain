"""Client minimal de l'API HTTP de Kubo (IPFS). Le nœud ne stocke que des paquets chiffrés."""
from __future__ import annotations

import httpx


class IPFSClient:
    def __init__(self, api_url: str = "http://127.0.0.1:5001", timeout: float = 30.0):
        self.api = api_url.rstrip("/") + "/api/v0"
        self.timeout = timeout
        # Connexion réutilisée : créer un client httpx à chaque appel coûte ~0,9 s sous Windows.
        self._http = httpx.Client(timeout=timeout)

    def add(self, data: bytes, pin: bool = True) -> str:
        r = self._http.post(
            f"{self.api}/add",
            params={"cid-version": 1, "pin": "true" if pin else "false"},
            files={"file": ("package.bin", data, "application/octet-stream")},
        )
        r.raise_for_status()
        return r.json()["Hash"]

    def cat(self, cid: str) -> bytes:
        r = self._http.post(f"{self.api}/cat", params={"arg": cid})
        r.raise_for_status()
        return r.content

    def pin(self, cid: str) -> None:
        """Épingle un paquet sur ce nœud : il en garde une copie et la sert aux autres nœuds."""
        r = self._http.post(f"{self.api}/pin/add", params={"arg": cid})
        r.raise_for_status()

    def is_pinned(self, cid: str) -> bool:
        r = self._http.post(f"{self.api}/pin/ls", params={"arg": cid, "type": "recursive"})
        return r.status_code == 200 and cid in r.json().get("Keys", {})

    def peer_id(self) -> str:
        r = self._http.post(f"{self.api}/id")
        r.raise_for_status()
        return r.json()["ID"]

    def peers(self) -> set[str]:
        """Identifiants des nœuds IPFS actuellement reliés à celui-ci."""
        r = self._http.post(f"{self.api}/swarm/peers")
        r.raise_for_status()
        return {p["Peer"] for p in r.json().get("Peers") or []}

    def sign(self, text: str) -> str:
        """Signe un texte avec la clé d'identité du nœud : prouve qu'on le contrôle."""
        r = self._http.post(f"{self.api}/key/sign", params={"key": "self"}, files={"file": ("t", text.encode("utf-8"))})
        r.raise_for_status()
        return r.json()["Signature"]

    def verify(self, peer_id: str, text: str, signature: str) -> bool:
        """Vérifie la signature d'un autre nœud, à partir de son seul identifiant."""
        r = self._http.post(f"{self.api}/key/verify", params={"key": peer_id, "signature": signature},
                            files={"file": ("t", text.encode("utf-8"))})
        return r.status_code == 200 and r.json().get("SignatureValid") is True

    def is_up(self) -> bool:
        try:
            return self._http.post(f"{self.api}/id", timeout=3).status_code == 200
        except httpx.HTTPError:
            return False
