"""Coffre à clés HashiCorp Vault : les secrets de chaque organisation, hors des fichiers.

Le coffre est utilisé si agent/data/vault.json existe (écrit par network/vault/setup_vault.py).
Sans lui, l'agent garde ses clés dans des fichiers. Il n'y a pas de repli silencieux de l'un à
l'autre : si le coffre est verrouillé ou arrêté, l'agent le dit et s'arrête.

Chaque organisation a un accès (AppRole) limité à son espace : « cti/orgs/<role>/ » pour celles du
laboratoire, « cti/membres/<role>/ » pour celles inscrites depuis le dashboard. Les deux groupes ont
des portes d'entrée distinctes : le service d'inscription n'a aucun droit sur la première. Contenu :
  account        clé du compte blockchain
  encryption     clé de chiffrement (clés des renseignements reçus)
  package_keys-* clés des renseignements publiés
  consortium     clé commune des membres
  misp           URL et clé d'API de son instance MISP

L'identifiant d'accès est gardé dans agent/data/<role>/vault.json. Sous Windows, il est chiffré
par DPAPI : il n'est utilisable que par ce compte Windows, sur cette machine.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import threading
from pathlib import Path

import httpx

MOUNT = "cti"
FOUNDERS, JOINED = "approle", "approle-membres"  # portes d'entrée
SPACES = {FOUNDERS: "orgs", JOINED: "membres"}
JOIN_ROLE = "_inscription"  # accès du service d'inscription : crée l'espace d'une nouvelle organisation
OPEN = "agent\\.venv\\Scripts\\python network\\vault\\setup_vault.py ouvrir"


class VaultError(RuntimeError):
    """Coffre arrêté, verrouillé ou accès refusé."""


# ------------------------------------------------------------------ protection locale (DPAPI)

def _dpapi(data: bytes, encrypt: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    crypt, kernel = ctypes.WinDLL("crypt32", use_last_error=True), ctypes.WinDLL("kernel32")
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    source = Blob(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    out = Blob()
    call = crypt.CryptProtectData if encrypt else crypt.CryptUnprotectData
    if not call(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(out)):  # 1 : sans fenêtre
        raise VaultError("accès au coffre illisible : il a été créé par un autre compte Windows ou sur une autre machine")
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        kernel.LocalFree(out.data)


def protect(text: str) -> str:
    if sys.platform == "win32":
        return "dpapi:" + base64.b64encode(_dpapi(text.encode(), True)).decode()
    return "clair:" + text  # pas d'équivalent : le fichier est réservé à son propriétaire (write_private)


def unprotect(text: str) -> str:
    kind, _, value = text.partition(":")
    return _dpapi(base64.b64decode(value), False).decode() if kind == "dpapi" else value


def write_private(path: Path, content: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(content, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


# ------------------------------------------------------------------ client

def request(http: httpx.Client, method: str, path: str, token: str | None = None, body: dict | None = None) -> httpx.Response:
    try:
        r = http.request(method, f"/v1/{path}", json=body, headers={"X-Vault-Token": token} if token else {})
    except httpx.HTTPError:
        raise VaultError(f"le coffre à clés ne répond pas : lancez Docker, puis « {OPEN} »") from None
    if r.status_code == 503:
        raise VaultError(f"le coffre à clés est verrouillé : lancez « {OPEN} »")
    return r


class Vault:
    """Espace d'une organisation dans le coffre."""

    def __init__(self, url: str, role: str, role_id: str, secret_id: str, entry: str = FOUNDERS):
        self.role, self.entry = role, entry
        self._login = {"role_id": role_id, "secret_id": secret_id}
        self._http = httpx.Client(base_url=url, timeout=15)
        self._token: str | None = None
        self._lock = threading.Lock()

    def call(self, method: str, path: str, body: dict | None = None) -> httpx.Response:
        for attempt in (1, 2):
            with self._lock:
                if self._token is None:
                    r = request(self._http, "POST", f"auth/{self.entry}/login", body=self._login)
                    if r.status_code != 200:
                        raise VaultError(f"le coffre refuse l'accès de « {self.role} »")
                    self._token = r.json()["auth"]["client_token"]
                token = self._token
            r = request(self._http, method, path, token, body)
            if r.status_code == 403 and attempt == 1:  # jeton expiré : une nouvelle connexion
                with self._lock:
                    if self._token == token:
                        self._token = None
                continue
            break
        if r.status_code == 403:
            raise VaultError(f"le coffre refuse cette opération à « {self.role} »")
        return r

    def check_open(self) -> None:
        """Échoue avec un message clair si le coffre est arrêté ou verrouillé."""
        if request(self._http, "GET", "sys/seal-status").json()["sealed"]:
            raise VaultError(f"le coffre à clés est verrouillé : lancez « {OPEN} »")

    def _path(self, name: str) -> str:
        return f"{MOUNT}/data/{SPACES[self.entry]}/{self.role}/{name}"

    def _get(self, name: str) -> tuple[dict | None, int]:
        r = self.call("GET", self._path(name))
        if r.status_code == 404:
            return None, ((r.json().get("data") or {}).get("metadata") or {}).get("version", 0)
        if r.status_code != 200:
            raise VaultError(f"lecture impossible dans le coffre (code {r.status_code})")
        data = r.json()["data"]
        return data["data"], data["metadata"]["version"]

    def read(self, name: str) -> dict | None:
        return self._get(name)[0]

    def update(self, name: str, change) -> dict:
        """Remplace le secret par change(secret actuel ou {}), sans perdre une écriture simultanée."""
        for _ in range(10):
            current, version = self._get(name)
            new = change(dict(current or {}))
            if new == current:
                return new
            r = self.call("POST", self._path(name), {"data": new, "options": {"cas": version}})
            if r.status_code == 200:
                return new
            if r.status_code != 400 or "check-and-set" not in r.text:
                break
        raise VaultError(f"écriture impossible dans le coffre (code {r.status_code})")

    def write(self, name: str, data: dict) -> None:
        self.update(name, lambda _: data)


# ------------------------------------------------------------------ accès des organisations

def enabled(root: Path) -> bool:
    return (root / "vault.json").exists()


def open_for(root: Path, role: str) -> Vault | None:
    """Espace de l'organisation, ou None si cette machine n'utilise pas de coffre."""
    if not enabled(root):
        return None
    url = json.loads((root / "vault.json").read_text(encoding="utf-8"))["url"]
    path = root / role / "vault.json"
    if not path.exists():
        raise VaultError(f"les clés de « {role} » ne sont pas dans le coffre : relancez « setup_vault.py installer »")
    access = json.loads(path.read_text(encoding="utf-8"))
    return Vault(url, role, access["roleId"], unprotect(access["secretId"]), access["entry"])


def grant(call, root: Path, role: str, entry: str) -> None:
    """Crée l'accès d'une organisation, limité à son espace. call(méthode, chemin, corps) -> réponse."""
    def ok(r: httpx.Response) -> httpx.Response:
        if r.status_code not in (200, 204):
            raise VaultError(f"accès au coffre non créé pour « {role} » (code {r.status_code})")
        return r

    ok(call("POST", f"auth/{entry}/role/{role}", {"token_policies": f"cti-{SPACES[entry]}", "token_ttl": "1h", "token_max_ttl": "4h"}))
    # L'identifiant nomme l'espace dans la règle d'accès ; le secret est l'autre moitié
    ok(call("POST", f"auth/{entry}/role/{role}/role-id", {"role_id": role}))
    secret = ok(call("POST", f"auth/{entry}/role/{role}/secret-id", {})).json()["data"]["secret_id"]
    write_private(root / role / "vault.json", {"entry": entry, "roleId": role, "secretId": protect(secret)})


def grant_new(root: Path, role: str) -> None:
    """Même chose depuis le service d'inscription, avec son accès restreint."""
    conf = json.loads((root / "vault.json").read_text(encoding="utf-8"))
    joiner = Vault(conf["url"], JOIN_ROLE, conf["roleId"], unprotect(conf["secretId"]))
    grant(joiner.call, root, role, JOINED)
