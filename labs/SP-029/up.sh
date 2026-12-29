#!/usr/bin/env bash
# Builds SP-029 on top of SP-032, whose sign-in service says who somebody is, and SP-058, whose code server holds the access policy. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-029; E=$LAB_HOME/evidence/sp-029; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,safe,managed,keys/{gateway/accounts,health},state/{gateway,decision,health,plans,office,data}} "$E/store"
cp "$C/ca.pem" "$C/identity-root.pem" "$LAB_HOME/sign-in/devices.pem" "$L/lab/"; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"; cp "$HERE/plans.json" "$L/lab/"
for who in ana noor hana dora ines mei omar; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
# A computer has one certificate, whichever lab brought it
for who in ana noor hana dora ines mei; do
  [ -d "$L/managed/$who" ] || { mkdir "$L/managed/$who"; [ ! -d "$LAB_HOME/sp-032/managed/$who" ] || cp -a "$LAB_HOME/sp-032/managed/$who/." "$L/managed/$who/"; }
  cert "$L/managed/$who/device" "$who" clientAuth "DNS:$who.devices.osa.test" "$LAB_HOME/sign-in/devices"
done
cert "$L/keys/gateway/access" access-gateway.osa.test serverAuth DNS:access-gateway.osa.test
# The gateway's key to sign in with, its second key for an outage, the key of device management, and the two emergency accounts' keys, which belong in a safe
key() { [ -f "$1.pem" ] || { openssl ecparam -name secp384r1 -genkey -noout -out "$1.pem"; openssl ec -in "$1.pem" -pubout -out "$1.pub" 2>/dev/null; }; }
for name in keys/gateway/key keys/gateway/emergency keys/health/events safe/emergency-1 safe/emergency-2; do key "$L/$name"; done
cp "$L/keys/gateway/emergency.pub" "$L/lab/"; cp "$L"/safe/*.pub "$L/keys/gateway/accounts/"
python3 -B "$HERE/inventory.py" "$ROOT/services/sign-in" "$L/managed" "$L/keys/health/inventory.json" "$L/keys/health/events.pem" "$L/lab/device-health.json"
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q -t osa-zero:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-029
docker run --rm --network container:osa-sp-058-code-1 -v "$HERE/policy:/policy:ro" -v "$HERE/repo.py:/repo.py:ro" -v "$ROOT/labs/SP-058:/sp-058:ro" -u "$LAB_UID:$LAB_GID" "$LAB_PYTHON" python -B /repo.py
echo decision-point > "$LAB_HOME/sp-032/lab/may-revoke"   # SP-032 lets the programs on this list end a person's sessions
# The sign-in service doesn't know the gateway yet. The owner of the applications proposes it, and the architect approves
at() { local who=$1; shift; bash "$ROOT/base/desk.sh" "$ROOT/labs/SP-032" "$who" "$@"; }
if ! at ines sso apps </dev/null | grep '"access-gateway"' >/dev/null; then
  jq --arg key "$(grep -v -e - "$L/keys/gateway/key.pub" | tr -d '\n')" '.applications["access-gateway"].key = $key' "$HERE/applications.json" > "$L/build/applications.json"
  at ines sso register "One gateway opens every application, after a decision for each" < "$L/build/applications.json" >/dev/null; at noor sso approve last </dev/null
fi
out=$(docker compose -f "$HERE/compose.yaml" up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in decision-point:"decision-point is ready" access-gateway:"access-gateway is ready" device-health:"device-health is ready" plans:"applications are ready" plans-connector:"connector is ready" \
  office-apps:"applications are ready" office-connector:"connector is ready" plans-data:"plans-data is ready" decision-log:"decision-log is ready"; do
  for _ in $(seq 240); do docker compose -f "$HERE/compose.yaml" logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:}" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-029-${s%%:*}-1"; exit 1
done
echo "the applications are open through one gateway: https://access-gateway.osa.test:8443"
