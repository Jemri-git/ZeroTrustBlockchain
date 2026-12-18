"""Accès aux smart contracts CTI-Chain via Web3.py."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from eth_account import Account
from eth_utils import keccak
import requests
from requests.adapters import HTTPAdapter
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError
from web3.middleware import ExtraDataToPOAMiddleware

TLP_NAMES = ["CLEAR", "GREEN", "AMBER", "RED"]
STATUS_NAMES = ["None", "PendingReview", "Validated", "Rejected", "Revoked", "Inconclusive"]


class ChainError(Exception):
    """Transaction refusée par un contrat (avec le nom de l'erreur Solidity si connu)."""


# Connexions HTTP maximum d'un agent vers son nœud. Sans session explicite, web3 en ouvre une
# par thread du serveur ; plusieurs agents sur le même nœud dépassaient alors la limite de
# Besu (80 connexions) et le nœud refusait toute nouvelle requête.
MAX_RPC_CONNECTIONS = 8


def _rpc_session() -> requests.Session:
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=1, pool_maxsize=MAX_RPC_CONNECTIONS, pool_block=True)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


class Chain:
    def __init__(self, rpc_url: str, deployment_file: Path, private_key: str):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}, session=_rpc_session()))
        # Les blocs QBFT portent les signatures des validateurs dans extraData : sans ce réglage,
        # web3 refuse de lire un bloc (horodatage utilisé pour l'échéance des votes).
        self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        self.deployment = json.loads(Path(deployment_file).read_text(encoding="utf-8"))
        self.account = Account.from_key(private_key)
        self.address = self.account.address
        self.c = {
            key: self.w3.eth.contract(address=v["address"], abi=v["abi"])
            for key, v in self.deployment["contracts"].items()
        }
        self._lock = threading.Lock()
        self._errors = self._index_errors()

    # ------------------------------------------------------------ transactions

    def _index_errors(self) -> dict[str, str]:
        out = {}
        for v in self.deployment["contracts"].values():
            for item in v["abi"]:
                if item.get("type") == "error":
                    sig = f"{item['name']}({','.join(i['type'] for i in item['inputs'])})"
                    out["0x" + keccak(text=sig)[:4].hex()] = item["name"]
        return out

    def _decode(self, exc: Exception) -> str:
        data = getattr(exc, "data", None)
        if isinstance(data, str) and data.startswith("0x") and len(data) >= 10:
            return self._errors.get(data[:10], data[:10])
        return str(exc)

    def send(self, fn, value: int = 0) -> Any:
        """Signe et envoie une transaction, attend sa confirmation et retourne le reçu."""
        with self._lock:
            try:
                tx = fn.build_transaction(
                    {
                        "from": self.address,
                        "nonce": self.w3.eth.get_transaction_count(self.address, "pending"),
                        "gasPrice": 0,
                        "chainId": self.w3.eth.chain_id,
                        "value": value,
                    }
                )
            except (ContractCustomError, ContractLogicError) as e:
                raise ChainError(self._decode(e)) from e
            # Plancher large (le gas est gratuit sur ce réseau) : entre l'estimation et l'inclusion, un
            # autre vote peut rendre celui-ci décisif, et il exécute alors aussi la décision finale.
            tx["gas"] = max(int(tx["gas"] * 1.3) + 50_000, 2_000_000)
            signed = self.account.sign_transaction(tx)
            tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
        if receipt.status != 1:
            raise ChainError(f"transaction échouée : {tx_hash.hex()}")
        return receipt

    def events(self, receipt, contract: str, event: str) -> list[dict]:
        ev = getattr(self.c[contract].events, event)
        return [dict(e["args"]) for e in ev().process_receipt(receipt, errors=_DISCARD)]

    # Besu refuse les requêtes de journaux couvrant plus de 5 000 blocs : on découpe.
    LOG_CHUNK = 4000

    def logs(self, contract: str, event: str, from_block: int, to_block: int) -> list:
        ev = getattr(self.c[contract].events, event)
        out = []
        for start in range(from_block, to_block + 1, self.LOG_CHUNK):
            out += ev().get_logs(from_block=start, to_block=min(start + self.LOG_CHUNK - 1, to_block))
        return out

    # ------------------------------------------------------------ lectures

    def call(self, contract: str, fn: str, *args):
        return getattr(self.c[contract].functions, fn)(*args).call()

    def intel(self, intel_id: int) -> dict:
        t = self.call("registry", "getIntel", intel_id)
        return {
            "id": intel_id,
            "producer": t[0],
            "cid": t[1],
            "cipherHash": "0x" + t[2].hex(),
            "dedupKey": "0x" + t[3].hex(),
            "tlp": TLP_NAMES[t[4]],
            "intelType": t[5],
            "observedAt": t[6],
            "submittedAt": t[7],
            "status": STATUS_NAMES[t[8]],
        }

    def review(self, intel_id: int) -> dict:
        r = self.call("validation", "getReview", intel_id)
        return {
            "producer": r[0],
            "reviewers": list(r[1]),
            "deadline": r[2],
            "approvals": r[3],
            "rejections": r[4],
            "novelVotes": r[5],
            "finalized": r[6],
            "approved": r[7],
            "reward": r[8],
        }


try:  # web3 >= 6
    from web3.logs import DISCARD as _DISCARD
except ImportError:  # pragma: no cover
    _DISCARD = None
