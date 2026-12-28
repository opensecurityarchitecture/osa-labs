# Stops every critical action: takes away the workflow's sign-in, and ends the session it has. Starting again takes two custodians.
path "auth/workflow/certs/critical-actions" { capabilities = ["read", "delete"] }
path "sys/leases/revoke-prefix/auth/workflow/login" { capabilities = ["update", "sudo"] }
