# The request service has certificates signed, each for one task. It can't read a signing key, and it can't change what a certificate may do.
path "ssh-broker/sign/session" { capabilities = ["update"] }
path "ssh-tier-0/sign/session" { capabilities = ["update"] }
path "ssh-tier-1/sign/session" { capabilities = ["update"] }
path "ssh-tier-2/sign/session" { capabilities = ["update"] }
path "ssh-tier-0/sign/scan" { capabilities = ["update"] }
path "ssh-tier-1/sign/scan" { capabilities = ["update"] }
path "ssh-tier-2/sign/scan" { capabilities = ["update"] }
