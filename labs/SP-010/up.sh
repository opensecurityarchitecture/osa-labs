#!/usr/bin/env bash
# Builds SP-010 on top of SP-057, whose identity service gives each program its certificate. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-010; E=$LAB_HOME/evidence/sp-010; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,registers,devices,build} "$L"/phones "$L"/state/{hr,people,leave,expenses,partner} "$L"/keys/{hr,people,leave,expenses,watch,partner,copy} "$E"
bash "$ROOT/services/sign-in/up.sh"
cp "$C/ca.pem" "$C/identity-root.pem" "$L/lab/"; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"
# A key for each application and program. The sign-in service gets the public half
key() { [ -f "$1.pem" ] || { openssl ecparam -name secp384r1 -genkey -noout -out "$1.pem"; openssl ec -in "$1.pem" -pubout -out "$1.pub" 2>/dev/null; }; }
for app in hr people leave expenses watch partner; do key "$L/keys/$app/key"; done; key "$L/keys/partner/other"
cert "$L/keys/partner/server" partner.lab.test serverAuth DNS:partner.lab.test; cert "$L/keys/copy/server" login.labs.test serverAuth DNS:login.labs.test; cert "$KEYS/people/vera" vera clientAuth DNS:vera.people.lab.test
[ -f "$L/state/partner/claims.json" ] || echo '{}' > "$L/state/partner/claims.json"
# Everybody's device and phone. The people service writes to the phones, and each desk reads its own
for who in $(sed -n 's/^ *{"who": "\([a-z]*\)", "desk".*/\1/p' "$HERE/guide.json"); do mkdir -p "$L/devices/$who" "$L/phones/$who"; done
cp "$HERE"/plane/* "$ROOT/services/sign-in/keycloak.py" "$L/build/"
out=$(docker build -q -t osa-people:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-010
cp "$LAB_HOME/sp-010/register.json" "$L/registers/sp-010.json"; cp "$LAB_HOME/sp-057/register.json" "$L/registers/sp-057.json"
setup() {   # with the setup's own account, whose key the custodians would hold
  docker run --rm --network osa-admin -e SIGN_IN=https://login.lab.test:8444 -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$LAB_HOME/sign-in/setup:/setup:ro" -v "$L/keys:/keys:ro" \
    -v "$ROOT/services/sign-in:/sign-in:ro" -v "$HERE/setup.py:/setup.py:ro" -v "$HERE/company.json:/company.json:ro" -v "$HERE/plane/apps.json:/apps.json:ro" -v "$L/state/people:/people:ro" osa-people:lab python -B /setup.py "$@"
}
setup
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(dc up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in hr people leave expenses "watch:the watch runs" "partner:the partner is ready"; do
  for _ in $(seq 60); do dc logs --no-log-prefix "${s%%:*}" 2>&1 | grep "$([ "${s#*:}" = "$s" ] && echo "$s is ready" || echo "${s#*:}")" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-010-${s%%:*}-1"; exit 1
done
python3 - "$HERE/seed.json" "$E/people.jsonl" <<'PY'
# The first people arrive from the HR records. Wait until the last has an account
import json, sys, time
from pathlib import Path
want, log = {r["who"] for r in json.load(open(sys.argv[1]))}, Path(sys.argv[2])
for _ in range(120):
    have = {json.loads(x)["who"] for x in log.read_text().splitlines() if '"account made"' in x} if log.exists() else set()
    if want <= have:
        sys.exit(print(f"{len(want)} people have an account from their HR record"))
    time.sleep(0.5)
sys.exit(f"these people have no account yet: {', '.join(sorted(want - have))}: docker logs osa-sp-010-people-1")
PY
setup administrators
