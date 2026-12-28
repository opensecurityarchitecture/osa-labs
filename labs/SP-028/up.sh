#!/usr/bin/env bash
# Builds SP-028 on top of SP-058's code server and build machines. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-028; E=$LAB_HOME/evidence/sp-028; BELOW=$ROOT/labs/SP-058; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{tokens,tokens-state,production,state} "$E"/{gate,tokens,production,archive}
cert "$KEYS/people/ines" ines clientAuth DNS:ines.people.lab.test
cert "$L/tokens/tokens" tokens.lab.test serverAuth DNS:tokens.lab.test
cert "$L/production/production" production.lab.test serverAuth DNS:production.lab.test
docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$KEYS/certs:/keys/certs:ro" -v "$KEYS/people:/keys/people:ro" \
  -v "$HERE/setup-keys.py:/setup.py:ro" "$LAB_PYTHON" python /setup.py
out=$(docker build -q -t osa-pipeline:lab "$HERE/plane" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-028
docker run --rm --network container:osa-sp-058-code-1 -v "$HERE/seed:/seed:ro" -v "$BELOW/setup.py:/setup58.py:ro" -v "$HERE/setup.py:/setup.py:ro" "$LAB_PYTHON" python /setup.py
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(dc up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in gate tokens:"token service" production archive; do
  for _ in $(seq 80); do dc logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:} is ready" >/dev/null && continue 2; sleep 0.5; done
  echo "${s%%:*} isn't ready: docker logs osa-sp-028-${s%%:*}-1"; exit 1
done
echo "the gate, the token service, production and the archive are ready"
