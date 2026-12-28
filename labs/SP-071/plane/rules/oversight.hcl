# Reads who may do what in both areas, and changes nothing.
path "sys/policies/acl/*" { capabilities = ["read", "list"] }
path "sys/auth" { capabilities = ["read"] }
path "auth/+/certs/*" { capabilities = ["read", "list"] }
path "workloads/sys/policies/acl/*" { capabilities = ["read", "list"] }
path "workloads/sys/auth" { capabilities = ["read"] }
path "workloads/auth/+/certs/*" { capabilities = ["read", "list"] }
path "workloads/identity/*" { capabilities = ["read", "list"] }
path "workloads/database/roles/*" { capabilities = ["read", "list"] }
