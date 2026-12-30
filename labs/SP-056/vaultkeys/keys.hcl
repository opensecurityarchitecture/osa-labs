# The vault's own key service. It knows nobody from the company's directory, and starts closed: two of its three parts open it.
ui = false
api_addr = "https://vault-keys.osa.test:8200"
cluster_addr = "https://127.0.0.1:8201"
storage "raft" {
  path = "/data"
  node_id = "vault"
}
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/keys/me.pem"
  tls_key_file = "/keys/me-key.pem"
  tls_client_ca_file = "/lab/recovery-ca.pem"
  tls_require_and_verify_client_cert = true
  tls_min_version = "tls13"
}
audit "file" "evidence" {
  options {
    file_path = "/evidence/keys.log"
    mode = "0644"
  }
}
