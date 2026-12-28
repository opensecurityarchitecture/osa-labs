#!/usr/bin/env bash
# Starts the key service: the certificates, the container, then the ceremony.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; export KEYS
. "$HERE/../certs.sh"; mkdir -p "$KEYS"/{data,custodians,machines} "$LAB_HOME/evidence/keys"
cert "$C/keys" keys.lab.test serverAuth DNS:keys.lab.test,DNS:localhost
for who in mei omar ana ravi nia sol; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.lab.test"; done
cert "$KEYS/machines/cluster" cluster clientAuth DNS:cluster.lab.test
out=$(docker compose -f "$HERE/compose.yaml" up -d --quiet-pull 2>&1) || { echo "$out" | tail -3; exit 1; }
docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$KEYS:/keys" -v "$LAB_HOME/evidence/keys:/evidence" \
  -v "$HERE/policies:/policies:ro" -v "$HERE/ceremony.py:/ceremony.py:ro" "$LAB_PYTHON" python /ceremony.py
echo "the key service is open: https://keys.lab.test:8200"
