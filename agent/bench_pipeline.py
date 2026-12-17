"""Temps de chaque étape hors chaîne du pipeline de l'agent, selon le nombre d'IoC.

    .venv\\Scripts\\python bench_pipeline.py

Étapes mesurées : anonymisation, construction du bundle STIX 2.1, chiffrement AES-256-GCM,
empreinte SHA-256, dépôt sur IPFS, lecture IPFS, vérification + déchiffrement, enveloppe ECIES
(chiffrement et ouverture). La transaction elle-même est mesurée par contracts/scripts/benchmark-besu.js.
Résultats : ../results/agent-pipeline.json
"""

from __future__ import annotations

import json
import statistics
import time
import uuid
from pathlib import Path

from ctiagent import crypto
from ctiagent.ipfs import IPFSClient
from ctiagent.stix_utils import IOC, build_bundle, bundle_to_bytes, sanitize

SIZES = [10, 100, 1000, 5000]
REPEAT = 5


def make_iocs(n: int) -> list[IOC]:
    tag = uuid.uuid4().hex[:8]
    out = []
    for i in range(n):
        k = i % 4
        if k == 0:
            out.append(IOC("ipv4", f"185.{(i // 65536) % 256}.{(i // 256) % 256}.{i % 256}", "C2"))
        elif k == 1:
            out.append(IOC("domain", f"c2-{tag}-{i}.example-bad.com", "domaine"))
        elif k == 2:
            out.append(IOC("url", f"https://dl-{tag}.example-bad.com/p/{i}.exe", "charge"))
        else:
            out.append(IOC("sha256", uuid.uuid4().hex + uuid.uuid4().hex, "binaire"))
    return out


def timed(fn):
    t = time.perf_counter()
    res = fn()
    return res, (time.perf_counter() - t) * 1000


def main() -> None:
    ipfs = IPFSClient()
    if not ipfs.is_up():
        raise SystemExit("IPFS injoignable sur 127.0.0.1:5001 : démarrer le réseau d'abord")
    priv = crypto.generate_encryption_key()
    pub = crypto.public_key_bytes(priv)

    results = []
    for n in SIZES:
        samples: dict[str, list[float]] = {}
        size = 0
        for _ in range(REPEAT):
            iocs = make_iocs(n)
            kept, ms = timed(lambda: sanitize(iocs).kept)
            samples.setdefault("anonymisation", []).append(ms)
            plain, ms = timed(lambda: bundle_to_bytes(build_bundle(kept, producer_name="Banc", tlp="GREEN", title="banc")))
            samples.setdefault("bundle STIX", []).append(ms)
            key = crypto.new_package_key()
            package, ms = timed(lambda: crypto.encrypt_package(plain, key))
            samples.setdefault("chiffrement AES-GCM", []).append(ms)
            digest, ms = timed(lambda: crypto.sha256(package))
            samples.setdefault("SHA-256", []).append(ms)
            cid, ms = timed(lambda: ipfs.add(package))
            samples.setdefault("dépôt IPFS", []).append(ms)
            fetched, ms = timed(lambda: ipfs.cat(cid))
            samples.setdefault("lecture IPFS", []).append(ms)

            def check():
                crypto.verify_package(fetched, digest)
                return crypto.decrypt_package(fetched, key)

            _, ms = timed(check)
            samples.setdefault("vérification + déchiffrement", []).append(ms)
            env, ms = timed(lambda: crypto.ecies_encrypt(pub, key))
            samples.setdefault("enveloppe ECIES", []).append(ms)
            _, ms = timed(lambda: crypto.ecies_decrypt(priv, env))
            samples.setdefault("ouverture ECIES", []).append(ms)
            size = len(package)

        steps = {k: round(statistics.median(v), 2) for k, v in samples.items()}
        row = {"iocs": n, "paquetOctets": size, "medianeMs": steps, "totalMs": round(sum(steps.values()), 1)}
        results.append(row)
        print(f"{n:>5} IoC, paquet {size / 1024:>8.1f} Ko, total {row['totalMs']:>8.1f} ms : "
              + ", ".join(f"{k} {v}" for k, v in steps.items()))

    out = Path(__file__).resolve().parent.parent / "results"
    out.mkdir(exist_ok=True)
    (out / "agent-pipeline.json").write_text(
        json.dumps({"repetitions": REPEAT, "statistique": "médiane", "mesures": results}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
