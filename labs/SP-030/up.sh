#!/usr/bin/env bash
# Builds SP-030 on top of SP-032, whose sign-in service gives out the tokens, and SP-058, whose code server holds the contract. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-030; E=$LAB_HOME/evidence/sp-030; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,kept,keys/{api,service,api-db,supplier,warehouse,help-desk},state/{keeper,service,config,watch}} "$E"/{calls,egress} "$LAB_HOME"/sp-010/{devices,phones}/{lea,milo}
cp "$C/ca.pem" "$C/identity-root.pem" "$L/lab/"; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"; cp "$C/ca.pem" "$C/identity-root.pem" "$L/keys/api-db/"
for who in ana ravi ines noor omar; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
mkdir -p "$L/managed/dora"; cert "$L/managed/dora/device" dora clientAuth DNS:dora.devices.osa.test "$LAB_HOME/sign-in/devices"   # the computer at the help desk
cert "$L/keys/api/api" api.osa.test serverAuth DNS:api.osa.test; cert "$L/keys/supplier/supplier" supplier.labs.test serverAuth DNS:supplier.labs.test; cert "$L/keys/api-db/db" api-db.osa.test serverAuth DNS:api-db.osa.test
cp "$C/identity-root.pem" "$L/keys/api-db/callers.pem"
# The gateway's key for its statements, a key for each program that signs in, and the one that the supplier gave to us
key() { [ -f "$1.pem" ] || { openssl ecparam -name secp384r1 -genkey -noout -out "$1.pem"; openssl ec -in "$1.pem" -pubout -out "$1.pub" 2>/dev/null; }; }
for name in api/statement warehouse/key help-desk/key; do key "$L/keys/$name"; done; cp "$L/keys/api/statement.pub" "$L/lab/"
[ -f "$L/keys/api/statement.p8.pem" ] || openssl pkcs8 -topk8 -nocrypt -in "$L/keys/api/statement.pem" -out "$L/keys/api/statement.p8.pem"
[ -f "$L/keys/supplier/ours" ] || openssl rand -hex 24 > "$L/keys/supplier/ours"; cp "$L/keys/supplier/ours" "$L/keys/service/supplier"
{ cat "$LAB_HOME/network/hosts"; echo "169.254.169.254 inside.labs.test"; } > "$L/egress-hosts"   # a listed name that leads to an address of ours, for the test
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q -t osa-api:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-030
docker run --rm --network container:osa-sp-058-code-1 -v "$HERE/apis:/apis:ro" -v "$HERE/repo.py:/repo.py:ro" -v "$ROOT/labs/SP-058:/sp-058:ro" -u "$LAB_UID:$LAB_GID" "$LAB_PYTHON" python -B /repo.py
# Three applications that the sign-in service doesn't know yet. The service's owner proposes them, and the architect approves
at() { local who=$1; shift; bash "$ROOT/base/desk.sh" "$ROOT/labs/SP-032" "$who" "$@"; }
if ! at ines sso apps </dev/null | grep '"warehouse"' >/dev/null; then
  for name in help-desk warehouse; do echo "$name $(grep -v -e - "$L/keys/$name/key.pub" | tr -d '\n')"; done > "$L/build/keys"
  jq --rawfile keys "$L/build/keys" 'reduce ($keys | split("\n")[] | select(. != "") | split(" ")) as $k (.; .applications[$k[0]].key = $k[1])' "$HERE/applications.json" > "$L/build/applications.json"
  at ines sso register "The orders API opens for customers, the help desk and the warehouse" < "$L/build/applications.json" >/dev/null; at noor sso approve last </dev/null
fi
out=$(docker compose -f "$HERE/compose.yaml" up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in gateway:"the gateway is ready" keeper:"api is ready" supplier:"supplier is ready" orders-api:"orders-api is ready" api-config:"api-config is ready" api-watch:"api-watch is ready"; do
  for _ in $(seq 240); do docker compose -f "$HERE/compose.yaml" logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:}" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-030-${s%%:*}-1"; exit 1
done
echo "the API is open: https://api.osa.test:8443/v2. Its contract came from apis/orders"
