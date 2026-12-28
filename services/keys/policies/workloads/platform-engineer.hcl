# Runs the area where workloads get their passwords, its rules included. A rule written here reaches nothing outside this area.
path "*" { capabilities = ["create", "read", "update", "delete", "list"] }
path "database/creds/*" { capabilities = ["deny"] }
