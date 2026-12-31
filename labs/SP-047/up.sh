#!/usr/bin/env bash
# Builds SP-047: four sandboxes for agents, the gateway in front of the tools, and the watch. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-047; E=$LAB_HOME/evidence/sp-047; export KEYS
. "$ROOT/services/certs.sh"
mkdir -p "$L"/{lab,build,old,policy,releases,tools/{ours,supplier}} "$L"/store/{data/{buckets,versions,iam},log} "$L"/state/{sessions,gateway,tickets,orders,mail,parcels} "$E"/{sessions,gateway,tickets,orders,mail,parcels} "$L/keys/pipeline"
for p in sessions tool-gateway tickets order-tool mail-tool agent-watch agent-log; do mkdir -p "$L/keys/$p"; cert "$L/keys/$p/me" "$p.osa.test" serverAuth,clientAuth "DNS:$p.osa.test"; done
mkdir -p "$L"/keys/{sandbox,parcels}; cert "$L/keys/sandbox/me" sandbox.osa.test serverAuth "$(printf 'DNS:sandbox-%s.osa.test,' 1 2 3 4 | sed 's/,$//')"; cert "$L/keys/parcels/me" parcels.labs.test serverAuth DNS:parcels.labs.test
chmod 711 "$L/keys/sandbox"; chmod 644 "$L/keys/sandbox/me.pem"; sudo chown 0:0 "$L/keys/sandbox/me-key.pem"   # the part that waits for a task is root in its container, without the right to pass over file permissions
for who in dora ines noor omar ana; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
signer() { [ -f "$L/keys/$1.pem" ] || openssl ecparam -name prime256v1 -genkey -noout -out "$L/keys/$1.pem"; openssl ec -in "$L/keys/$1.pem" -pubout -out "$L/lab/$2.pub" 2>/dev/null; }
signer sessions/sign sessions; signer pipeline/release release; cp "$C/ca.pem" "$L/lab/trust.pem"
{ [ -f "$L/lab/registry.json" ] && cmp -s "$HERE/policy/gateway.rego" "$L/policy/gateway.rego"; } || python3 -B "$HERE/helpers.py" "$L"
chmod 755 "$L/lab"; chmod 644 "$L"/lab/*   # an agent in a sandbox reads the public keys here, and nothing else of ours
touch "$E"/gateway/{alerts,calls}.jsonl "$E"/sessions/sessions.jsonl
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q --build-arg "BASE=$LAB_PYTHON" -t osa-agents:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
quiet() { local out; out=$("$@" 2>&1) || { tail -5 <<<"$out"; exit 1; }; }
quiet dc up -d --quiet-pull log
for who in gateway reader; do
  for _ in $(seq 20); do
    dc exec -T log sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access "$1" --secret "$2" --role user 2>&1' sh "$who" "$(cat "$L/store/$who.key")" | grep -iE "created|exists" >/dev/null && break; sleep 0.5
  done
done
docker run --rm --network osa-security -u "$LAB_UID:$LAB_GID" --cap-drop ALL -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/store/accounts.json:/accounts.json:ro" osa-agents:lab python -B /store.py
quiet dc --profile forgotten create --quiet-pull helper
quiet dc up -d --quiet-pull
for s in sessions gateway tickets orders mail parcels watch; do
  for _ in $(seq 160); do dc logs --no-log-prefix "$s" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.5; done; echo "$s isn't ready: docker logs osa-sp-047-$s-1"; exit 1
done
echo "three agents are registered, and four sandboxes wait for a task. A first one: ./lab as dora agents ticket 1"
