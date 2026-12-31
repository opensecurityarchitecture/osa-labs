#!/usr/bin/env bash
# Builds SP-062: the critical data, the approved ways out, the locked records and the case file. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-062; E=$LAB_HOME/evidence/sp-062; export KEYS
. "$ROOT/services/certs.sh"
mkdir -p "$L"/{lab,build,history,says} "$L"/store/{data/{buckets,versions,iam},log} "$L"/state/{data,routes,cases,outside} "$E"/{data,routes,cases,watch}
for p in critical-data routes data-watch data-cases activity-records; do mkdir -p "$L/keys/$p"; cert "$L/keys/$p/me" "$p.osa.test" serverAuth,clientAuth "DNS:$p.osa.test"; done
mkdir -p "$L/keys/mailboxes"; cert "$L/keys/mailboxes/me" mailboxes.labs.test serverAuth DNS:mailboxes.labs.test
for who in ana ravi dora paul ines mei sam zoe hana june grace omar vera tom; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
cp "$C/ca.pem" "$L/lab/trust.pem"
[ -f "$L/history/history.jsonl" ] || python3 -B "$HERE/helpers.py" "$L"
chmod 755 "$L/lab"; chmod 644 "$L"/lab/*
touch "$E"/data/data.jsonl "$E"/routes/routes.jsonl "$E"/cases/cases.jsonl "$E"/watch/{watch,alerts}.jsonl
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q --build-arg "BASE=$LAB_PYTHON" -t osa-datacare:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
quiet() { local out; out=$("$@" 2>&1) || { tail -5 <<<"$out"; exit 1; }; }
quiet dc up -d --quiet-pull records
for who in writer reader holder sam; do
  role="user"; [ "$who" != sam ] || role="admin"   # Sam looks after the store, by name. The keeper's own key stays in the safe
  for _ in $(seq 20); do
    dc exec -T records sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access "$1" --secret "$2" --role "$3" 2>&1' sh "$who" "$(cat "$L/store/$who.key")" "$role" | grep -iE "created|exists" >/dev/null && break; sleep 0.5
  done
done
docker run --rm --network osa-security -u "$LAB_UID:$LAB_GID" --cap-drop ALL -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/store/accounts.json:/accounts.json:ro" osa-datacare:lab python -B /store.py
quiet dc up -d --quiet-pull
for s in data routes outside cases watch; do
  for _ in $(seq 160); do dc logs --no-log-prefix "$s" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.5; done; echo "$s isn't ready: docker logs osa-sp-062-$s-1"; exit 1
done
echo "five sets are critical, and each use leaves a record. A first one: ./lab as ana data open designs 1-3"
