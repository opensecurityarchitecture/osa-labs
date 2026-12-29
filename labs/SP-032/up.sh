#!/usr/bin/env bash
# Builds SP-032 on top of SP-010, whose sign-in service and passkeys it uses, and SP-058, whose code server holds the approved settings. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-032; E=$LAB_HOME/evidence/sp-032; S=$LAB_HOME/sign-in; FIRST=$ROOT/labs/SP-010; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,public,partners,managed,safe} "$L"/keys/{portal,payroll,travel,signin-config} "$L"/state/{portal,signin-config} "$E"
cp "$C/ca.pem" "$C/identity-root.pem" "$L/lab/"; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"
# A key for each application. The code server gets the public half, and with it the sign-in service. The gateway has a second one, for what it tells the old payroll
key() { [ -f "$1.pem" ] || { openssl ecparam -name secp384r1 -genkey -noout -out "$1.pem"; openssl ec -in "$1.pem" -pubout -out "$1.pub" 2>/dev/null; }; }
for app in portal payroll travel signin-config; do key "$L/keys/$app/key"; done; key "$L/keys/payroll/pass-on"; cp "$L/keys/payroll/pass-on.pub" "$L/lab/"
for app in portal payroll travel; do cp "$L/keys/$app/key.pub" "$L/public/$app.pub"; done; cp "$LAB_HOME/sp-010/keys/partner/key.pub" "$L/partners/partner.pub"
# A certificate for each computer that the company manages, with the name of its user
for who in $(sed -n 's/^ *{"who": "\([a-z]*\)", "desk".*/\1/p' "$HERE/guide.json"); do
  mkdir -p "$L/managed/$who" "$LAB_HOME/sp-010/devices/$who"; cert "$L/managed/$who/device" "$who" clientAuth "DNS:$who.devices.osa.test" "$S/devices"; cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"
done
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q -t osa-signin:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-032
# With the setup's own account, whose key the custodians would hold
docker run --rm --network osa-admin -e SIGN_IN=https://login.osa.test:8444 -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$S/setup:/setup:ro" -v "$L/keys:/keys:ro" -v "$L/safe:/safe" \
  -v "$ROOT/services/sign-in:/sign-in:ro" -v "$FIRST/setup.py:/first/setup.py:ro" -v "$FIRST/company.json:/company.json:ro" -v "$HERE/setup.py:/modern.py:ro" osa-signin:lab python -B /modern.py
docker run --rm --network container:osa-sp-058-code-1 -v "$HERE/settings:/settings:ro" -v "$L/public:/public:ro" -v "$L/partners:/partners:ro" -v "$HERE/repo.py:/repo.py:ro" -v "$ROOT/labs/SP-058:/sp-058:ro" -u "$LAB_UID:$LAB_GID" "$LAB_PYTHON" python -B /repo.py
out=$(docker compose -f "$HERE/compose.yaml" up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in portal records-api legacy-gateway payroll-old signin-config; do
  for _ in $(seq 240); do docker compose -f "$HERE/compose.yaml" logs --no-log-prefix "$s" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.5; done; echo "$s isn't ready: docker logs osa-sp-032-$s-1"; exit 1
done
echo "the portal is up: https://portal.osa.test:8443. Its settings came from identity/settings"
