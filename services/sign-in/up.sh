#!/usr/bin/env bash
# Starts the sign-in service: its database, Keycloak and the door in front. The labs that use it add their own people and applications.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; S=$LAB_HOME/sign-in; export KEYS
. "$HERE/../certs.sh"; mkdir -p "$S"/{db,server/trust,door,setup} "$LAB_HOME/evidence/sign-in"; chmod 755 "$LAB_HOME/evidence/sign-in"
cert "$S/db/db" sign-in-db.osa.test serverAuth DNS:sign-in-db.osa.test
cert "$S/server/server" sign-in-server.osa.test serverAuth DNS:sign-in-server.osa.test
cert "$S/server/client" keycloak clientAuth DNS:sign-in-server.osa.test
cert "$S/door/door" login.osa.test serverAuth DNS:login.osa.test
authority "$S/devices" "managed devices"; cp "$S/devices.pem" "$S/door/"; cp "$S/devices.pem" "$S/server/trust/"   # a lab gives a certificate to each device that it manages
for d in db server door server/trust; do cp "$C/ca.pem" "$S/$d/ca.pem"; done; cp "$C/identity-root.pem" "$S/server/trust/"   # a lab may add the authority of a partner here
openssl pkcs8 -topk8 -nocrypt -outform DER -in "$S/server/client-key.pem" -out "$S/server/client-key.der"
# The key with which the setup and each program sign in to Keycloak. Keycloak knows the public half
key() { [ -f "$1/key.pem" ] || { mkdir -p "$1"; openssl ecparam -name secp384r1 -genkey -noout -out "$1/key.pem"; openssl ec -in "$1/key.pem" -pubout -out "$1/key.pub" 2>/dev/null; }; }
key "$S/setup"
[ -f "$S/setup/done" ] || [ -f "$S/first.env" ] || printf 'KC_BOOTSTRAP_ADMIN_CLIENT_ID=first\nKC_BOOTSTRAP_ADMIN_CLIENT_SECRET=%s\n' "$(openssl rand -hex 32)" > "$S/first.env"
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(dc up -d --quiet-pull 2>&1) || { echo "$out" | tail -3; exit 1; }
sleep 1; [ "$(docker inspect -f '{{.State.Status}}' osa-sign-in-door-1)" = running ] || { echo "the door didn't start:"; docker logs --tail 2 osa-sign-in-door-1; exit 1; }
out=$(docker build -q -t osa-sign-in-setup:lab --build-arg "BASE=$LAB_PYTHON" - < "$HERE/setup.Dockerfile" 2>&1) || { echo "$out" | tail -3; exit 1; }
FIRST=(); [ ! -f "$S/first.env" ] || FIRST=(--env-file "$S/first.env")
docker run --rm --network osa-admin -e SIGN_IN=https://login.osa.test:8444 -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$C/ca.pem:/lab/ca.pem:ro" -v "$S/setup:/setup" \
  "${FIRST[@]}" -v "$HERE/realm.py:/realm.py:ro" -v "$HERE/keycloak.py:/keycloak.py:ro" osa-sign-in-setup:lab python -B /realm.py
if [ -f "$S/first.env" ]; then rm "$S/first.env"; touch "$S/setup/done"; fi
echo "the sign-in service is up: https://login.osa.test:8443"
