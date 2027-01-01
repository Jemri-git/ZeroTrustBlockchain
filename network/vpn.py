"""Ouvre (ou ferme) les liaisons du consortium aux autres machines du réseau privé Tailscale.

  python network/vpn.py ouvrir    partage la passerelle et les liaisons entre nœuds
  python network/vpn.py fermer    retire ces partages
  python network/vpn.py etat      affiche les partages en cours

Seuls ces ports sont partagés, et seulement dans le réseau Tailscale (ni Internet, ni Wi-Fi).
Les API des nœuds, Keycloak, MISP et les agents restent accessibles depuis cette machine uniquement.
"""
from __future__ import annotations

import shutil
import subprocess
import sys

GATEWAY = 8098
PORTS = [GATEWAY, 30303, 30313, 30323, 30333, 4001, 4011, 4021, 4031]  # passerelle, Besu, IPFS


def tailscale(*args: str) -> subprocess.CompletedProcess:
    exe = shutil.which("tailscale") or r"C:\Program Files\Tailscale\tailscale.exe"
    try:
        return subprocess.run([exe, *args], capture_output=True, text=True, encoding="utf-8", timeout=60)
    except FileNotFoundError:
        sys.exit("Tailscale n'est pas installé sur cette machine")
    except subprocess.TimeoutExpired as e:
        sys.exit(f"Tailscale attend une action de votre part :\n{e.stdout or ''}{e.stderr or ''}")


def main() -> None:
    action = sys.argv[1] if len(sys.argv) == 2 else ""
    if action not in ("ouvrir", "fermer", "etat"):
        sys.exit(__doc__)
    if action == "etat":
        print(tailscale("serve", "status").stdout)
        return
    for port in PORTS:
        r = tailscale("serve", "--bg", f"--tcp={port}", f"tcp://127.0.0.1:{port}") if action == "ouvrir" \
            else tailscale("serve", f"--tcp={port}", "off")
        if r.returncode and action == "ouvrir":
            sys.exit(f"port {port} : {(r.stderr or r.stdout).strip()}")
    if action == "fermer":
        print("  partages retirés")
        return
    ip = tailscale("ip", "-4").stdout.split()[0]
    print(f"  {len(PORTS)} ports partagés dans le réseau Tailscale\n\n  À lancer sur l'autre machine, dans le dossier agent :")
    print(f"  .venv\\Scripts\\python -m ctiagent connect --to {ip}")


if __name__ == "__main__":
    main()
