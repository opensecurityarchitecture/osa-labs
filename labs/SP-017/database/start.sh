# shellcheck shell=sh
# Gives the database its certificate, and a first password for the built-in administrator that nobody sees or uses.
set -e
cp /keys/db.pem /keys/db-key.pem /keys/callers.pem /run/tls/; head -c 32 /dev/urandom | sha256sum | cut -d' ' -f1 > /run/tls/unused
chown postgres /run/tls/*; chmod 600 /run/tls/*
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/run/tls/db.pem -c ssl_key_file=/run/tls/db-key.pem -c ssl_ca_file=/run/tls/callers.pem -c hba_file=/lab/hba.conf -c ident_file=/lab/ident.conf
