#!/usr/bin/env bash
# Runs a piece of work in the key service that takes two custodians: together.sh <program> <folder it reads, as /rules> [custodian ...]
# OUT names a folder for what it writes. Name one custodian to see it fail.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; WORK=$1 RULES=$2; shift 2
exec docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -e PYTHONPATH=/shared -v "$HERE/custodians.py:/shared/custodians.py:ro" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" \
  -v "$KEYS/certs:/keys/certs:ro" -v "$KEYS/people:/keys/people:ro" -v "$KEYS/custodians:/keys/custodians:ro" -v "$LAB_HOME/evidence/keys:/evidence:ro" \
  -v "$RULES:/rules:ro" -v "$WORK:/work.py:ro" ${OUT:+-v "$OUT:/out"} "$LAB_PYTHON" python -B /work.py "$@"
