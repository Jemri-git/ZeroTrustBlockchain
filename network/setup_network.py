"""Génère le réseau de laboratoire CTI-Chain : 4 nœuds Besu (QBFT) et l'essaim IPFS privé (4 nœuds).

Étapes :
  1. comptes de démonstration (coordinateur + 5 organisations) -> accounts.json
  2. génération de la genèse QBFT et des clés des 4 validateurs (image Besu)
  3. fichier .env (enode du nœud d'amorçage) et swarm.key IPFS

Usage :  python network/setup_network.py [--force]
Les clés produites sont des clés de LABORATOIRE : ne jamais les réutiliser ailleurs.
"""
from __future__ import annotations

import argparse
import json
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

from eth_account import Account

BESU_IMAGE = "hyperledger/besu:24.12.2"
CHAIN_ID = 1337
HERE = Path(__file__).resolve().parent
ROLES = ["admin", "bank", "hospital", "telecom", "cert", "mallory"]
NAMES = {
    "admin": "Coordinateur",
    "bank": "Banque",
    "hospital": "Hôpital",
    "telecom": "Télécom",
    "cert": "CERT",
    "mallory": "Mallory Corp (acteur malveillant simulé)",
}


def run(cmd: list[str], check: bool = True) -> int:
    print("  $", " ".join(cmd))
    return subprocess.run(cmd, check=check).returncode


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="régénère tout (efface les données de chaîne)")
    args = ap.parse_args()

    nodes_dir = HERE / "nodes"
    if nodes_dir.exists() and not args.force:
        sys.exit("Le réseau existe déjà (network/nodes). Relancer avec --force pour tout régénérer.")
    for p in (nodes_dir, HERE / "generated", HERE / "data"):
        shutil.rmtree(p, ignore_errors=True)

    # 1. Comptes de démonstration
    accounts = []
    for role in ROLES:
        acct = Account.create()
        accounts.append(
            {"role": role, "name": NAMES[role], "address": acct.address, "privateKey": "0x" + acct.key.hex().removeprefix("0x")}
        )
    (HERE / "accounts.json").write_text(json.dumps(accounts, indent=2), encoding="utf-8")
    print(f"[1/3] {len(accounts)} comptes de démonstration -> network/accounts.json")

    # 2. Genèse QBFT + clés des validateurs
    config = {
        "genesis": {
            "config": {
                "chainId": CHAIN_ID,
                "berlinBlock": 0,
                "londonBlock": 0,
                "zeroBaseFee": True,
                "contractSizeLimit": 2147483647,
                "qbft": {"blockperiodseconds": 10, "epochlength": 30000, "requesttimeoutseconds": 20},
            },
            "nonce": "0x0",
            "timestamp": "0x58ee40ba",
            "gasLimit": "0x1fffffffffffff",
            "difficulty": "0x1",
            "mixHash": "0x63746963616c2062797a616e74696e65206661756c7420746f6c6572616e6365",
            "coinbase": "0x0000000000000000000000000000000000000000",
            "alloc": {a["address"].lower().removeprefix("0x"): {"balance": "0x3635C9ADC5DEA00000"} for a in accounts},
        },
        "blockchain": {"nodes": {"generate": True, "count": 4}},
    }
    gen = HERE / "generated"
    gen.mkdir()
    (gen / "qbftConfigFile.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    mount = gen.as_posix()
    # Sur Docker Desktop (Windows), le générateur écrit ses fichiers puis signale à tort
    # « Output directory already exists » : on vérifie donc le résultat plutôt que le code retour.
    run([
        "docker", "run", "--rm", "-v", f"{mount}:/data", BESU_IMAGE,
        "operator", "generate-blockchain-config",
        "--config-file=/data/qbftConfigFile.json", "--to=/data/networkFiles", "--private-key-file-name=key",
    ], check=False)
    net = gen / "networkFiles"
    if not (net / "genesis.json").exists() or len(list((net / "keys").glob("*/key"))) != 4:
        sys.exit("Échec de la génération de la genèse QBFT (voir la sortie de Besu ci-dessus).")
    shutil.copy(net / "genesis.json", HERE / "genesis.json")
    key_dirs = sorted(p for p in (net / "keys").iterdir() if p.is_dir())
    enodes = []
    for i, kd in enumerate(key_dirs, start=1):
        nd = nodes_dir / f"node{i}"
        nd.mkdir(parents=True)
        shutil.copy(kd / "key", nd / "key")
        shutil.copy(kd / "key.pub", nd / "key.pub")
        enodes.append((kd / "key.pub").read_text().strip().removeprefix("0x"))
    print(f"[2/3] genèse QBFT et {len(key_dirs)} validateurs -> network/genesis.json, network/nodes/")

    # 3. .env et clé de l'essaim IPFS privé
    bootnode = f"enode://{enodes[0]}@172.28.0.11:30303"
    (HERE / ".env").write_text(f"BESU_IMAGE={BESU_IMAGE}\nBOOTNODE={bootnode}\n"
                               f"KEYCLOAK_ADMIN_PASSWORD={secrets.token_urlsafe(18)}\n", encoding="utf-8")
    swarm = HERE / "ipfs"
    swarm.mkdir(exist_ok=True)
    (swarm / "swarm.key").write_text(f"/key/swarm/psk/1.0.0/\n/base16/\n{secrets.token_hex(32)}\n", encoding="utf-8")
    # Clé secrète du consortium pour les empreintes de déduplication (HMAC-SHA256).
    # En exploitation réelle, elle serait distribuée hors bande aux seuls membres.
    (HERE / "consortium.key").write_text(secrets.token_hex(32), encoding="utf-8")
    print("[3/3] .env (enode d'amorçage, mot de passe admin Keycloak), ipfs/swarm.key et consortium.key")
    print("\nDémarrage :  docker compose -f network/docker-compose.yml up -d")


if __name__ == "__main__":
    main()
