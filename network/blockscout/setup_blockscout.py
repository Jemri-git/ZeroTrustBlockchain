"""Explorateur de blocs Blockscout (facultatif) : http://127.0.0.1:8095

  python network/blockscout/setup_blockscout.py

Crée les mots de passe (network/blockscout/.env), démarre les conteneurs, attend l'indexation puis
transmet le code source des contrats, pour que les transactions s'affichent avec le nom des fonctions.
À lancer après le déploiement des contrats, avec le Python de l'agent. Peut être relancé sans risque.
"""
from __future__ import annotations

import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
URL = "http://127.0.0.1:8095"
API = f"{URL}/api/v2"
BESU = "http://127.0.0.1:8545"
COMPOSE = ["docker", "compose", "-f", str(HERE / "docker-compose.yml")]
CONTRACTS = {
    "participants": "ParticipantRegistry",
    "reputation": "ReputationManager",
    "token": "CTIToken",
    "registry": "CTIRegistry",
    "validation": "ValidationManager",
    "access": "AccessManager",
}


def get(path: str) -> dict | None:
    try:
        r = httpx.get(f"{API}{path}", timeout=15)
        return r.json() if r.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        return None


def wait(what: str, ready, seconds: int) -> None:
    print(f"  attente : {what}…", flush=True)
    end = time.time() + seconds
    while time.time() < end:
        if ready():
            return
        time.sleep(3)
    sys.exit(f"délai dépassé ({what}) : voir docker logs cti-blockscout-backend, puis relancer ce script")


def rpc(calls: list[tuple[str, list]]) -> list:
    body = [{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)]
    answers = httpx.post(BESU, json=body, timeout=60).raise_for_status().json()
    return [a["result"] for a in sorted(answers, key=lambda a: a["id"])]


def sql(text: str) -> list[str]:
    r = subprocess.run(["docker", "exec", "-i", "cti-blockscout-db", "psql", "-U", "blockscout", "-d", "blockscout",
                        "-qtA", "-v", "ON_ERROR_STOP=1"], input=text, capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        sys.exit(f"base de Blockscout : {r.stderr.strip()[:300]}")
    return r.stdout.split()


def fill_contract_code() -> None:
    """Besu ne garde que l'état récent : il ne rend plus le code d'un contrat à son bloc de création, et
    Blockscout le redemande sans fin. On le lit donc dans l'état actuel et on l'inscrit dans sa base."""
    missing = sql("select encode(created_contract_address_hash, 'hex') from transactions "
                  "where created_contract_address_hash is not null and created_contract_code_indexed_at is null;")
    if not missing:
        return
    codes = rpc([("eth_getCode", ["0x" + a, "latest"]) for a in missing])
    lines = ["begin;"]
    for address, code in zip(missing, codes):
        code = bytes.fromhex((code or "0x")[2:]).hex()
        lines.append(f"update addresses set contract_code = decode('{code}', 'hex') where hash = decode('{address}', 'hex');")
        lines.append("update transactions set created_contract_code_indexed_at = now() "
                     f"where created_contract_address_hash = decode('{address}', 'hex');")
    sql("\n".join([*lines, "commit;"]))
    subprocess.run([*COMPOSE, "restart", "backend"], check=True, capture_output=True)
    print(f"  code de {len(missing)} contrats ajouté")
    time.sleep(5)
    wait("redémarrage de l'indexeur", lambda: get("/stats") is not None, 300)


def source_of(name: str) -> tuple[str, str, str] | None:
    """(version du compilateur, entrée JSON standard, nom complet) depuis les artefacts Hardhat."""
    for f in (ROOT / "contracts" / "artifacts" / "build-info").glob("*.json"):
        info = json.loads(f.read_text(encoding="utf-8"))
        for path, contracts in info["output"]["contracts"].items():
            if name in contracts:
                return f"v{info['solcLongVersion']}", json.dumps(info["input"]), f"{path}:{name}"
    return None


def verified(address: str) -> bool:
    return bool((get(f"/smart-contracts/{address}") or {}).get("is_verified"))


def main() -> None:
    deployment = ROOT / "contracts" / "deployments" / "besu.json"
    if not deployment.exists():
        sys.exit("contrats non déployés : suivez d'abord la partie « Démarrage » du README")
    env = HERE / ".env"
    if not env.exists():
        env.write_text(f"BLOCKSCOUT_DB_PASSWORD={secrets.token_hex(16)}\n"
                       f"BLOCKSCOUT_SECRET_KEY={secrets.token_hex(40)}\n", encoding="utf-8")
    subprocess.run([*COMPOSE, "up", "-d"], check=True)
    wait("démarrage de Blockscout", lambda: get("/stats") is not None, 300)
    head = int(rpc([("eth_blockNumber", [])])[0], 16)
    wait(f"indexation de {head + 1} blocs",
         lambda: int(sql(f"select count(*) from blocks where consensus and number <= {head};")[0]) >= head * 0.99, 1800)  # les derniers blocs arrivent ensuite
    fill_contract_code()

    deployed = json.loads(deployment.read_text(encoding="utf-8"))["contracts"]
    if all(verified(deployed[key]["address"]) for key in CONTRACTS):
        print(f"  contrats déjà reconnus\n\n  Explorateur de blocs : {URL}")
        return
    subprocess.run([*COMPOSE, "up", "-d", "verifier"], check=True)
    wait("service de vérification", lambda: (get("/smart-contracts/verification/config") or {})
         .get("solidity_compiler_versions"), 300)
    for key, name in CONTRACTS.items():
        address = deployed[key]["address"]
        wait(f"indexation de {name}", lambda: (get(f"/addresses/{address}") or {}).get("is_contract"), 900)
        if verified(address):
            print(f"  {name:<20} déjà reconnu")
            continue
        source = source_of(name)
        if source is None:
            sys.exit("artefacts absents : lancez « npx.cmd hardhat compile » dans contracts")
        version, standard_input, full_name = source
        r = httpx.post(f"{API}/smart-contracts/{address}/verification/via/standard-input", timeout=60,
                       data={"compiler_version": version, "contract_name": full_name,
                             "autodetect_constructor_args": "true", "license_type": "none"},
                       files={"files[0]": ("input.json", standard_input, "application/json")})
        if r.status_code != 200:
            sys.exit(f"{name} refusé par Blockscout (HTTP {r.status_code}) : {r.text[:200]}")
        wait(f"lecture du code de {name}", lambda: verified(address), 180)
        print(f"  {name:<20} reconnu")
    subprocess.run([*COMPOSE, "stop", "verifier"], check=True, capture_output=True)
    print(f"\n  Explorateur de blocs : {URL}")


if __name__ == "__main__":
    main()
