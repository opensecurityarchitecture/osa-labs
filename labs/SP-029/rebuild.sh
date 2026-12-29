#!/usr/bin/env bash
# Rebuilds the decision point: the last approved policy from the code server, a new key for grants, and every open session closed.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); D=${LAB_HOME:?}/sp-029/state/decision; begun=$SECONDS
OLD=$(grep -o '"kid": "[^"]*"' "$LAB_HOME/sp-029/state/gateway/settings.json" | head -1)
docker compose -f "$HERE/compose.yaml" rm -sf decision-point >/dev/null 2>&1
rm -rf "$D/grants.pem" "$D/decide.json" "$D/policy"
docker compose -f "$HERE/compose.yaml" up -d decision-point >/dev/null 2>&1
for _ in $(seq 120); do docker logs osa-sp-029-decision-point-1 2>&1 | grep "decision-point is ready" >/dev/null && break; sleep 0.5; done
bash "$ROOT/base/desk.sh" "$HERE" omar work close all </dev/null
for _ in $(seq 60); do grep -lF "$OLD" "$LAB_HOME"/sp-029/state/{gateway,plans,office,data}/settings.json >/dev/null || break; sleep 0.5; done   # until nobody takes a grant of the old key
echo "the decision point is rebuilt in $((SECONDS - begun)) s, with the approved policy and a new key"
