#!/usr/bin/env bash
# Builds SP-017 on top of SP-057 and SP-058. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-017; E=$LAB_HOME/evidence/sp-017; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,secret,packages,records,first,keys/{policy,ledger,ledger-db,updates},state/{policy,zone-firewall,flow-records},walls} "$E"
for who in noor nils omar ines ana; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
for name in ledger updates; do cert "$L/keys/$name/$name" "$name.osa.test" serverAuth "DNS:$name.osa.test"; done
cert "$L/keys/ledger-db/db" ledger-db.osa.test serverAuth DNS:ledger-db.osa.test; cp "$C/identity-root.pem" "$L/keys/ledger-db/callers.pem"
cp "$C/ca.pem" "$L/lab/ca.pem"; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"
# The policy manager signs what is approved. The key for packages stays out of every container
[ -f "$L/keys/policy/policy.key" ] || openssl ecparam -name secp384r1 -genkey -noout -out "$L/keys/policy/policy.key"
[ -f "$L/first/packages.key" ] || openssl ecparam -name secp384r1 -genkey -noout -out "$L/first/packages.key"
openssl ec -in "$L/keys/policy/policy.key" -pubout -out "$L/lab/policy.pub" 2>/dev/null; openssl ec -in "$L/first/packages.key" -pubout -out "$L/lab/updates.pub" 2>/dev/null
echo "a tool, version 2" > "$L/packages/tool"; echo "a tool, version 3, from somebody else" > "$L/packages/tool-unsigned"
openssl dgst -sha384 -sign "$L/first/packages.key" "$L/packages/tool" | base64 -w0 > "$L/packages/tool.sig"
[ -f "$L/secret/ana" ] || openssl rand -hex 12 > "$L/secret/ana"
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q -t osa-zones:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-017
docker run --rm --network container:osa-sp-058-code-1 -v "$HERE/network:/network:ro" -v "$HERE/plane:/plane:ro" -v "$HERE/repo.py:/repo.py:ro" -v "$ROOT/labs/SP-058:/sp-058:ro" "$LAB_PYTHON" python -B /repo.py
out=$(docker compose -f "$HERE/compose.yaml" up -d --quiet-pull 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in zone-firewall flow-records policy ledger ledger-db-guard updates desktop-1 desktop-2 reports test-1 test-2; do
  for _ in $(seq 240); do docker compose -f "$HERE/compose.yaml" logs --no-log-prefix "$s" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.5; done; echo "$s isn't ready: docker logs osa-sp-017-$s-1"; exit 1
done
echo "the zones are ready. Their rules came from network/rules"
