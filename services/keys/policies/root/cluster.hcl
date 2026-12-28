# The cluster's control plane has its database key wrapped and unwrapped. It can't read the key that does it, or change it.
path "transit/encrypt/cluster" { capabilities = ["update"] }
path "transit/decrypt/cluster" { capabilities = ["update"] }
path "transit/keys/cluster" { capabilities = ["read"] }
