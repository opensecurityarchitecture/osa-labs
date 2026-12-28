# Sees every rule and sign-in in this area. A change goes through the workflow, whoever asks.
path "sys/policies/acl/*" { capabilities = ["read", "list"] }
path "auth/cert/certs/*" { capabilities = ["read", "list"] }
path "identity/*" { capabilities = ["read", "list"] }
path "database/roles/*" { capabilities = ["read", "list"] }
