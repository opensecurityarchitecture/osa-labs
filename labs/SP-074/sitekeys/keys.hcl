# The key service at one site. Each site has its own, with a policy and an unlocking key of its own, so neither needs the other to start.
ui = false
api_addr = "https://localhost:8200"
cluster_addr = "https://127.0.0.1:8201"
storage "raft" {
  path = "/data"
  node_id = "site"
}
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/keys/me.pem"
  tls_key_file = "/keys/me-key.pem"
  tls_min_version = "tls12"
}
# Stands in for a hardware module: a key on this site's own disk opens the service after a restart
seal "static" {
  current_key_id = "lab-1"
  current_key = "file:///keys/unlock.key"
}
audit "file" "evidence" {
  options {
    file_path = "/evidence/audit.log"
    mode = "0644"
  }
}
