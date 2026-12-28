#!/usr/bin/env bash
# Two custodians put the gate in place, and lift a freeze the same way. Name one custodian to see it fail.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service
exec docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$KEYS/certs:/keys/certs:ro" -v "$KEYS/people:/keys/people:ro" -v "$KEYS/custodians:/keys/custodians:ro" \
  -v "$LAB_HOME/evidence/keys:/evidence:ro" -v "$HERE/plane/rules:/rules:ro" -v "$HERE/plane/custodians.py:/custodians.py:ro" "$LAB_PYTHON" python /custodians.py "$@"
