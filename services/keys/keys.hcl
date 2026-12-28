ui = true
api_addr = "https://keys.lab.test:8200"
cluster_addr = "https://127.0.0.1:8201"
storage "raft" {
  path = "/data"
  node_id = "lab"
}
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/lab/certs/keys.pem"
  tls_key_file = "/lab/certs/keys-key.pem"
  tls_min_version = "tls12"
}
# Who used which key, and when. Values are hashed.
audit "file" "evidence" {
  options {
    file_path = "/evidence/audit.log"
    mode = "0644"
  }
}
