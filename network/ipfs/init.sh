#!/bin/sh
# Nœud IPFS privé : aucun pair public, pas de passerelle, API sur le réseau Docker.
set -e
ipfs bootstrap rm --all
ipfs config --json Routing.Type '"dht"'
ipfs config Addresses.API /ip4/0.0.0.0/tcp/5001
ipfs config --json Gateway.NoFetch true
ipfs config --json Swarm.DisableNatPortMap true
ipfs config --json AutoConf.Enabled false 2>/dev/null || true
