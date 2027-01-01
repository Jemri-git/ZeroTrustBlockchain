# Stockage Raft : chaque écriture est sur le disque avant d'être confirmée.
storage "raft" {
  path    = "/vault/file"
  node_id = "cti"
}

# Sans TLS : le port n'est ouvert que sur 127.0.0.1 (voir docker-compose.yml).
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

api_addr      = "http://127.0.0.1:8200"
cluster_addr  = "http://127.0.0.1:8201"
disable_mlock = true
ui            = false
