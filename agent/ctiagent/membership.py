"""Dossiers d'adhésion (hors chaîne) et annuaire du coordinateur.

Le dossier contient l'identité de l'organisation (nom, contact) et ses paramètres
techniques. Il ne va jamais sur la chaîne : le registre n'en garde que l'empreinte SHA-256
et un identifiant opaque. Le dossier est signé avec le compte de l'organisation, ce qui
prouve au coordinateur qu'il vient bien du titulaire du compte qui a fait la demande.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_defunct

SIGN_PREFIX = "CTI-Chain : dossier d'adhésion "


def new_org_id() -> bytes:
    """Identifiant opaque : 32 octets aléatoires, sans lien avec le nom de l'organisation."""
    return os.urandom(32)


def make_dossier(*, name: str, contact: str, account: str, org_id: bytes, enc_pub_key: bytes,
                 agent_url: str | None = None) -> dict:
    return {
        "version": 1,
        "orgId": "0x" + org_id.hex(),
        "account": account,
        "name": name,
        "contact": contact,
        "encPubKey": "0x" + enc_pub_key.hex(),
        "agentUrl": agent_url,
        "submittedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        # L'aléa empêche de retrouver le dossier en devinant nom et contact à partir de l'empreinte
        "salt": os.urandom(16).hex(),
    }


def display_name(name: str) -> str:
    """Nom affiché. Les premiers réseaux ont inscrit Mallory avec une mention entre parenthèses : le
    dossier signé ne peut plus changer (son empreinte est sur la chaîne), la mention est donc retirée ici."""
    return name.removesuffix(" (acteur malveillant simulé)")


def dossier_hash(dossier: dict) -> bytes:
    canonical = json.dumps(dossier, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).digest()


def justification_hash(text: str) -> bytes:
    return hashlib.sha256(text.strip().encode("utf-8")).digest()


def sign_dossier(dossier: dict, private_key: str) -> str:
    msg = encode_defunct(text=SIGN_PREFIX + "0x" + dossier_hash(dossier).hex())
    return "0x" + Account.sign_message(msg, private_key).signature.hex().removeprefix("0x")


def signer_of(dossier: dict, signature: str) -> str:
    msg = encode_defunct(text=SIGN_PREFIX + "0x" + dossier_hash(dossier).hex())
    return Account.recover_message(msg, signature=signature)


def _request_message(purpose: str, at: int, record: dict | None):
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) if record else ""
    return encode_defunct(text=f"CTI-Chain : {purpose} {at} {body}")


def sign_request(purpose: str, private_key: str, at: int, record: dict | None = None) -> str:
    """Demande signée entre agents ; l'objet (purpose) empêche de la réutiliser pour autre chose."""
    return "0x" + Account.sign_message(_request_message(purpose, at, record), private_key).signature.hex().removeprefix("0x")


def request_signer(purpose: str, at: int, signature: str, record: dict | None = None) -> str:
    return Account.recover_message(_request_message(purpose, at, record), signature=signature)


class DossierStore:
    """Dossiers reçus et journal des décisions, chez le coordinateur uniquement."""

    def __init__(self, data_dir: Path):
        self.dir = data_dir / "dossiers"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.journal = data_dir / "decisions.jsonl"

    def save(self, account: str, dossier: dict, signature: str) -> None:
        record = {"dossier": dossier, "signature": signature,
                  "receivedAt": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        (self.dir / f"{account}.json").write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")

    def get(self, account: str) -> dict | None:
        path = self.dir / f"{account}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def log_decision(self, entry: dict) -> None:
        with self.journal.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def decisions(self) -> list[dict]:
        if not self.journal.exists():
            return []
        return [json.loads(line) for line in self.journal.read_text(encoding="utf-8").splitlines() if line.strip()]
