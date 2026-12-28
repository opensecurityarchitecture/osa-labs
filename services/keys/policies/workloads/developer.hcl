# Sees which secrets exist, and reads none in this environment.
path "database/roles" { capabilities = ["list"] }
path "database/roles/*" { capabilities = ["list"] }
