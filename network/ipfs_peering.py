"""Relie les nœuds IPFS des organisations entre eux (essaim privé CTI-Chain).

À lancer après « docker compose up -d ». Pour chaque nœud, le script lit son identifiant (PeerID),
puis déclare les trois autres comme pairs permanents (Peering.Peers, conservé au redémarrage)
et s'y connecte tout de suite. Les API IPFS ne sont accessibles que depuis cette machine.

Utilisation : python network/ipfs_peering.py
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# organisation -> (URL de l'API sur la machine, adresse du nœud sur le réseau Docker)
NODES = {
    "bank": ("http://127.0.0.1:5001", "172.28.0.20"),
    "hospital": ("http://127.0.0.1:5011", "172.28.0.21"),
    "telecom": ("http://127.0.0.1:5021", "172.28.0.22"),
    "cert": ("http://127.0.0.1:5031", "172.28.0.23"),
}


def call(api: str, cmd: str, *args: str, **params: str) -> dict:
    query = urllib.parse.urlencode([("arg", a) for a in args] + list(params.items()))
    req = urllib.request.Request(f"{api}/api/v0/{cmd}?{query}", method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        body = r.read().decode()
    return json.loads(body) if body.strip() else {}


def wait_up(api: str, tries: int = 30) -> str:
    for _ in range(tries):
        try:
            return call(api, "id")["ID"]
        except (urllib.error.URLError, OSError):
            time.sleep(2)
    sys.exit(f"nœud IPFS injoignable : {api} (lancer docker compose up -d)")


def main() -> None:
    ids = {org: wait_up(api) for org, (api, _) in NODES.items()}
    for org, (api, _) in NODES.items():
        peers = [{"ID": ids[o], "Addrs": [f"/ip4/{ip}/tcp/4001"]} for o, (_, ip) in NODES.items() if o != org]
        call(api, "config", "Peering.Peers", json.dumps(peers), json="true")
        for p in peers:
            addr = f"{p['Addrs'][0]}/p2p/{p['ID']}"
            try:
                call(api, "swarm/peering/add", addr)
            except urllib.error.HTTPError:
                pass  # déjà présent
    # Les connexions s'établissent en quelques secondes : on attend jusqu'à 30 s.
    links = {}
    for _ in range(15):
        for org, (api, _) in NODES.items():
            connected = {p["Peer"] for p in call(api, "swarm/peers").get("Peers") or []}
            links[org] = [o for o in NODES if o != org and ids[o] in connected]
        if all(len(v) == len(NODES) - 1 for v in links.values()):
            break
        time.sleep(2)
    for org, ok in links.items():
        print(f"  ipfs-{org:<9} {ids[org][:16]}…  relié à {len(ok)}/{len(NODES) - 1} : {', '.join(ok) or '-'}")


if __name__ == "__main__":
    main()
