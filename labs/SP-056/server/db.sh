#!/bin/sh
# The directory's database in the clean room. A new run starts it from nothing, with an account that takes the pipeline's certificate and no password.
set -eu
until [ -f /server/go ]; do sleep 1; done
run=$(cat /server/go); [ "$run" = "$(cat /var/lib/postgresql/run 2>/dev/null || true)" ] || { find /var/lib/postgresql -mindepth 1 -delete; echo "$run" > /var/lib/postgresql/run; }
cp /server/keys/* /server/conf/hba.conf /run/tls/; head -c 32 /dev/urandom | sha256sum | cut -d' ' -f1 > /run/tls/unused; chown postgres /run/tls/*; chmod 600 /run/tls/*
me=$$; (while [ "$(cat /server/go 2>/dev/null)" = "$run" ]; do sleep 1; done; kill -INT $me) &
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/run/tls/db.pem -c ssl_key_file=/run/tls/db-key.pem -c ssl_ca_file=/run/tls/ca.pem -c hba_file=/run/tls/hba.conf
