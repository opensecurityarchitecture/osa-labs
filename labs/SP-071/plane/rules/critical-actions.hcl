# The workflow alone changes who may do what in the workloads' area. This rule sits one level above, with the workflow's sign-in,
# so the workflow can't widen it. A change here takes two custodians.
path "workloads/sys/policies/acl/*" { capabilities = ["create", "read", "update", "delete", "list"] }
path "workloads/auth/cert/certs/*" { capabilities = ["create", "read", "update", "delete", "list"] }
path "workloads/database/roles/*" { capabilities = ["create", "read", "update", "delete", "list"] }
path "workloads/identity/*" { capabilities = ["create", "read", "update", "delete", "list"] }
