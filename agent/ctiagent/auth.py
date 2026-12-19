"""Utilisateurs d'une organisation et sessions de l'API de son agent.

Deux modes (CTI_AUTH) :
  keycloak (par défaut)  les utilisateurs se connectent sur le Keycloak du consortium ; l'agent
                         vérifie le jeton d'accès (KeycloakVerifier, en fin de fichier)
  local                  comptes propres à l'agent, décrits ci-dessous (repli sans Keycloak)

Chaque agent a ses propres utilisateurs (agent/data/<role>/users.json, hors dépôt), avec un
profil qui fixe ce qu'ils peuvent faire au nom de l'organisation :

  lecteur      consulte le catalogue, lit et exporte les renseignements déjà accessibles
  analyste     + publie, importe des sources, relit et vote, exporte vers MISP
  responsable  + engage l'organisation : paie un accès (tokens CTI), retire une publication ;
               sur l'agent du coordinateur, décide des adhésions

Les mots de passe sont hachés avec scrypt. Une session est un jeton aléatoire gardé en mémoire
par l'agent (8 h) ; un redémarrage de l'agent oblige à se reconnecter. Les utilisateurs se
gèrent en ligne de commande (python -m ctiagent user ...), sans redémarrer l'agent.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path

PROFILES = ("lecteur", "analyste", "responsable")

PERMISSIONS = {
    "read": {"lecteur", "analyste", "responsable"},
    "publish": {"analyste", "responsable"},
    "review": {"analyste", "responsable"},
    "misp": {"analyste", "responsable"},
    "access": {"responsable"},
    "revoke": {"responsable"},
    "membership": {"responsable"},
    "node": {"responsable"},
}

SESSION_TTL = 8 * 3600
MAX_FAILURES = 5
LOCK_SECONDS = 300
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


def can(profile: str, permission: str) -> bool:
    return profile in PERMISSIONS[permission]


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or os.urandom(16)
    return salt.hex(), hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT).hex()


def check_password_strength(password: str) -> None:
    if len(password) < 10:
        raise ValueError("mot de passe trop court (10 caractères minimum)")


@dataclass
class Session:
    login: str
    profile: str
    expires: float


class LoginLocked(Exception):
    """Trop d'échecs de connexion récents pour cet identifiant."""


class UserStore:
    def __init__(self, data_dir: Path):
        self.path = data_dir / "users.json"
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}
        self._failures: dict[str, list[float]] = {}

    # ------------------------------------------------------------ comptes

    def _load(self) -> dict:
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def _save(self, users: dict) -> None:
        self.path.write_text(json.dumps(users, indent=2, ensure_ascii=False), encoding="utf-8")

    def users(self) -> list[dict]:
        return [{"login": k, "profile": v["profile"]} for k, v in sorted(self._load().items())]

    def add(self, login: str, profile: str, password: str) -> None:
        if profile not in PROFILES:
            raise ValueError(f"profil inconnu : {profile} (attendu : {', '.join(PROFILES)})")
        check_password_strength(password)
        with self._lock:
            users = self._load()
            salt, digest = hash_password(password)
            users[login] = {"profile": profile, "salt": salt, "hash": digest}
            self._save(users)
            # un changement de profil ou de mot de passe ferme les sessions ouvertes
            self._sessions = {t: s for t, s in self._sessions.items() if s.login != login}

    def remove(self, login: str) -> bool:
        with self._lock:
            users = self._load()
            found = users.pop(login, None) is not None
            self._save(users)
            self._sessions = {t: s for t, s in self._sessions.items() if s.login != login}
            return found

    # ------------------------------------------------------------ sessions

    def login(self, login: str, password: str) -> tuple[str, Session] | None:
        now = time.time()
        with self._lock:
            recent = [t for t in self._failures.get(login, []) if now - t < LOCK_SECONDS]
            self._failures[login] = recent
            if len(recent) >= MAX_FAILURES:
                raise LoginLocked(f"trop d'échecs : réessayez dans {int(LOCK_SECONDS - (now - recent[0]))} s")
        user = self._load().get(login)
        # même coût de calcul que l'identifiant existe ou non
        salt = bytes.fromhex(user["salt"]) if user else b"\0" * 16
        _, digest = hash_password(password, salt)
        if not user or not hmac.compare_digest(digest, user["hash"]):
            with self._lock:
                self._failures[login].append(now)
            return None
        with self._lock:
            self._failures.pop(login, None)
            token = secrets.token_urlsafe(32)
            session = Session(login, user["profile"], now + SESSION_TTL)
            self._sessions[token] = session
        return token, session

    def session(self, token: str) -> Session | None:
        # Le fichier des utilisateurs est relu à chaque requête : un utilisateur supprimé ou
        # changé de profil en ligne de commande perd sa session sans redémarrer l'agent.
        users = self._load()
        with self._lock:
            s = self._sessions.get(token)
            if s is None:
                return None
            user = users.get(s.login)
            if s.expires < time.time() or user is None or user["profile"] != s.profile:
                del self._sessions[token]
                return None
            return s

    def logout(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)


# ------------------------------------------------------------------ Keycloak (OIDC)

AUDIENCE = "cti-agent"


class InvalidToken(Exception):
    """Jeton absent, mal signé, expiré ou émis pour un autre usage."""


class WrongOrganisation(Exception):
    """Jeton valide, mais l'utilisateur appartient à une autre organisation."""


class KeycloakVerifier:
    """Vérifie les jetons d'accès émis par le realm Keycloak du consortium.

    Contrôles : signature RS256 avec les clés publiées par Keycloak (JWKS, mises en cache),
    émetteur, audience « cti-agent », expiration ; puis l'attribut « cti_org » doit désigner
    l'organisation de cet agent. Le profil est le plus élevé des rôles de realm de l'utilisateur.
    """

    def __init__(self, base_url: str, realm: str, organisation: str):
        import jwt  # PyJWT, importé ici pour que le mode local n'en dépende pas

        self._jwt = jwt
        self.issuer = f"{base_url.rstrip('/')}/realms/{realm}"
        self.organisation = organisation
        self._jwks = jwt.PyJWKClient(f"{self.issuer}/protocol/openid-connect/certs", cache_keys=True,
                                     lifespan=300, timeout=5)

    def verify(self, token: str) -> Session:
        jwt = self._jwt
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=AUDIENCE, issuer=self.issuer,
                                options={"require": ["exp", "iss", "aud"]}, leeway=10)
        except jwt.PyJWKClientConnectionError as e:
            raise InvalidToken("Keycloak injoignable : impossible de vérifier le jeton") from e
        except jwt.PyJWTError as e:
            raise InvalidToken(f"jeton refusé : {e}") from e
        if claims.get("cti_org") != self.organisation:
            raise WrongOrganisation("ce compte appartient à une autre organisation")
        roles = set(claims.get("realm_access", {}).get("roles", []))
        profiles = [p for p in PROFILES if p in roles]
        if not profiles:
            raise WrongOrganisation("aucun profil CTI-Chain (lecteur, analyste ou responsable) pour ce compte")
        return Session(claims.get("preferred_username", claims.get("sub", "?")), profiles[-1], float(claims["exp"]))
