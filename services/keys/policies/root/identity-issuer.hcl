# SPIRE signs with keys that stay in the key service, and has the root sign its authority. It can't read a key.
path "signing/*" { capabilities = ["create", "read", "update", "delete", "list"] }
path "signing/export/*" { capabilities = ["deny"] }
path "signing/backup/*" { capabilities = ["deny"] }
path "pki/root/sign-intermediate" { capabilities = ["update"] }
