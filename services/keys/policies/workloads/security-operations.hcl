# Cuts off an identity: removes its way in, and takes back what it was given.
path "auth/cert/certs/*" { capabilities = ["read", "delete", "list"] }
path "sys/leases/revoke-prefix/*" { capabilities = ["update", "sudo"] }
path "sys/leases/lookup/*" { capabilities = ["list", "sudo"] }
