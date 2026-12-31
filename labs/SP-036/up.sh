#!/usr/bin/env bash
# Builds SP-036: the response team's own rooms beside a small company. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-036; E=$LAB_HOME/evidence/sp-036; export KEYS
. "$ROOT/services/certs.sh"
SERVERS=(dispatch quotes files); OURS=(response-signin incident-cases channel workspace evidence containment); THEIRS=(company-signin watcher "${SERVERS[@]}")
mkdir -p "$L"/{lab,build,store,secrets,team} "$L"/store/{data/{buckets,versions,iam},log} "$L"/state/{response-signin,cases,channel,containment,company-signin,regulator,status} "$E"/company/{company-signin,watcher,regulator,dispatch,quotes,files}
for s in "${SERVERS[@]}"; do mkdir -p "$L/disks/$s" "$L/run/$s" "$L/clean/$s"; cp -R "$HERE/server/clean/$s/." "$L/clean/$s/"; done
# The team has an authority of its own. The company's certificates open nothing in its rooms
authority "$L/response-ca" "response CA"; cp "$L/response-ca.pem" "$L/lab/response.pem"; cp "$C/ca.pem" "$L/lab/company.pem"; cat "$C/ca.pem" "$L/response-ca.pem" > "$L/lab/trust.pem"
for p in "${OURS[@]}"; do mkdir -p "$L/keys/$p"; cert "$L/keys/$p/me" "$p.osa.test" serverAuth,clientAuth "DNS:$p.osa.test" "$L/response-ca"; done
for p in "${THEIRS[@]}"; do mkdir -p "$L/keys/$p"; cert "$L/keys/$p/me" "$p.osa.test" serverAuth "DNS:$p.osa.test"; done
for p in regulator status; do mkdir -p "$L/keys/$p"; cert "$L/keys/$p/me" "$p.labs.test" serverAuth "DNS:$p.labs.test"; done
for who in grace noor omar june mei ines felix; do mkdir -p "$L/team/$who"; cert "$L/team/$who/me" "$who" clientAuth "DNS:$who.response.osa.test" "$L/response-ca"; done   # in real life each one is on a hardware key
cert "$KEYS/people/nils" nils clientAuth DNS:nils.people.osa.test
signer() { [ -f "$L/keys/$1.pem" ] || openssl ecparam -name prime256v1 -genkey -noout -out "$L/keys/$1.pem"; openssl ec -in "$L/keys/$1.pem" -pubout -out "$L/lab/$2.pub" 2>/dev/null; }
signer response-signin/sign sign; signer company-signin/sign company-sign; signer watcher/sign watcher; signer incident-cases/statements statements
for who in ana ines mei nils dispatch; do [ -f "$L/secrets/$who" ] || openssl rand -base64 18 > "$L/secrets/$who"; done
python3 -B "$HERE/helpers.py" "$L"
touch "$E"/{alerts,sign-ins,orders}.jsonl "$E"/company/{company-signin/sign-ins,watcher/watcher,regulator/regulator}.jsonl
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q --build-arg "BASE=$LAB_PYTHON" -t osa-incident:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
quiet() { local out; out=$("$@" 2>&1) || { tail -5 <<<"$out"; exit 1; }; }
quiet dc up -d --quiet-pull evidence
for who in collector analyst; do
  for _ in $(seq 20); do
    dc exec -T evidence sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access "$1" --secret "$2" --role user 2>&1' sh "$who" "$(cat "$L/store/$who.key")" | grep -iE "created|exists" >/dev/null && break; sleep 0.5
  done
done
docker run --rm --network osa-response -u "$LAB_UID:$LAB_GID" --cap-drop ALL -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/store/accounts.json:/accounts.json:ro" osa-incident:lab python -B /store.py
quiet dc up -d --quiet-pull
for s in response-signin cases channel workspace containment company-signin dispatch quotes files watcher regulator status; do
  for _ in $(seq 160); do dc logs --no-log-prefix "$s" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.5; done; echo "$s isn't ready: docker logs osa-sp-036-$s-1"; exit 1
done
echo "the response team has its own rooms, and three servers of the company work. The plan: ./lab as omar incident plan"
