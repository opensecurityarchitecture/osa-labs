# Two custodians together can make a token that may do everything, for as long as a repair takes. Each shows a part of the key, and the log names both.
path "sys/generate-root-token/*" { capabilities = ["create", "read", "update", "delete", "sudo"] }
