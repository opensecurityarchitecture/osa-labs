# Sees which keys and certificates there are. A change here takes two custodians, who make a new root token together.
path "signing/*" { capabilities = ["read", "list"] }
path "pki/*" { capabilities = ["read", "list"] }
