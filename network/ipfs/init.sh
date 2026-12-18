#!/bin/sh
# Nœud IPFS privé : aucun pair public, pas de passerelle, API sur le réseau Docker.
# Les pairs (les nœuds des autres organisations) sont déclarés par network/ipfs_peering.py.
set -e
ipfs bootstrap rm --all
ipfs config --json Routing.Type '"dht"'
ipfs config Addresses.API /ip4/0.0.0.0/tcp/5001
ipfs config --json Gateway.NoFetch true
ipfs config --json Swarm.DisableNatPortMap true
ipfs config --json AutoConf.Enabled false 2>/dev/null || true
# Le profil « server » filtre les adresses privées : on les autorise, car les pairs de
# l'essaim sont sur le réseau Docker (172.28.0.0/24). L'essaim reste fermé par swarm.key.
ipfs config --json Swarm.AddrFilters '[]'
ipfs config --json Addresses.NoAnnounce '[]'
