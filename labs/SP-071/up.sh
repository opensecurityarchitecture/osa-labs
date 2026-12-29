#!/usr/bin/env bash
# Builds SP-071 on top of SP-057, whose key service is the critical system here. Run again, it repairs what is missing and lifts a freeze.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-071; E=$LAB_HOME/evidence/sp-071; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{holders,door,state} "$E"/{door,oversight/copies}
# Critical accounts have an authority of their own. An everyday certificate, even for the same person, opens nothing here.
authority "$L/holders-ca" "critical roles CA"
for who in mei-critical ines-critical; do cert "$L/holders/$who" "$who" clientAuth "DNS:$who.people.osa.test" "$L/holders-ca"; done
cert "$L/door/door" critical.osa.test serverAuth DNS:critical.osa.test; cat "$L/holders-ca.pem" "$C/identity-root.pem" > "$L/door/clients.pem"
out=$(docker build -q -t osa-critical:lab "$HERE/plane" 2>&1) || { echo "$out" | tail -5; exit 1; }
bash "$HERE/custodians.sh"
python3 "$ROOT/services/identity/register.py" SP-071
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(dc up -d --quiet-pull 2>&1) || { echo "$out" | tail -3; exit 1; }
g() { dc exec -T gitea gitea admin user "$@" </dev/null; }
for _ in $(seq 60); do g list >/dev/null 2>&1 && break; sleep 0.5; done
# The workflow is the only administrator here. Its password is random, nobody sees it, and signing in with a password is switched off.
g list 2>/dev/null | grep critical-actions >/dev/null || g create --username critical-actions --email critical-actions@osa.test --random-password --must-change-password=false --admin >/dev/null
for _ in $(seq 90); do dc logs --no-log-prefix workflow 2>&1 | grep "the workflow is ready" >/dev/null && READY=1 && break; sleep 0.5; done
[ -n "${READY:-}" ] || { echo "the workflow isn't ready: docker logs osa-sp-071-workflow-1"; exit 1; }
for _ in $(seq 60); do [ -f "$LAB_HOME/evidence/sp-071/oversight/paths.json" ] && { echo "the workflow is ready: https://critical.osa.test:8443"; exit 0; }; sleep 0.5; done
echo "the oversight zone sees nothing yet: docker logs osa-sp-071-oversight-1"; exit 1
