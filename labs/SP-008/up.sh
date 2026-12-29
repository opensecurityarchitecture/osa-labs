#!/usr/bin/env bash
# Builds SP-008 on top of SP-057 and SP-058. The shop's first release goes the whole way: a change, a review, a build, a signature and an approval.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-008; E=$LAB_HOME/evidence/sp-008; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,first,rules,release,pictures,backups,devices/{lea,kit},keys/{edge,shopfront,deployer,store-db,pictures,site-events,backup}} "$E"/{edge,events}
for who in ana ravi mei noor omar; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
cert "$L/keys/edge/store" store.osa.test serverAuth DNS:store.osa.test; cert "$L/keys/edge/edge" edge clientAuth DNS:edge.osa.test
for name in shopfront deployer; do cert "$L/keys/$name/$name" "$name.osa.test" serverAuth "DNS:$name.osa.test"; done
for name in pictures site-events; do cert "$L/keys/$name/store" "$name.osa.test" serverAuth "DNS:$name.osa.test"; done
cert "$L/keys/store-db/db" store-db.osa.test serverAuth DNS:store-db.osa.test; cp "$C/ca.pem" "$L/keys/store-db/ca.pem"; cert "$L/keys/backup/backup" backup clientAuth DNS:backup.osa.test
cp "$C/ca.pem" "$L/lab/ca.pem"; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"
cp "$HERE"/plane/* "$ROOT/labs/SP-058/plane/common.py" "$L/build/"
for image in shopfront shop; do out=$(docker build -q --target "$image" -t "osa-$image:lab" "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }; done
python3 "$ROOT/services/identity/register.py" SP-008
docker run --rm --network container:osa-sp-058-code-1 -v "$HERE/seed:/seed:ro" -v "$HERE/repo.py:/repo.py:ro" -v "$ROOT/labs/SP-058:/sp-058:ro" "$LAB_PYTHON" python -B /repo.py
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
fresh=; docker volume inspect osa-sp-008_shop >/dev/null 2>&1 || fresh=1
out=$(dc up -d --quiet-pull store-db 2>&1) || { echo "$out" | tail -3; exit 1; }
for _ in $(seq 120); do docker exec osa-sp-008-store-db-1 pg_isready -q -h 127.0.0.1 -p 5432 2>/dev/null && break; sleep 0.5; done
if [ -n "$fresh" ]; then   # a first password for the key service's own account, which the key service changes at once
  openssl rand -hex 24 > "$L/first/password"
  printf "ALTER ROLE keys PASSWORD '%s';\n" "$(cat "$L/first/password")" | docker exec -i osa-sp-008-store-db-1 psql -q -U postgres shop
  [ -z "${RESTORE:-}" ] || docker exec -i osa-sp-008-store-db-1 pg_restore -U postgres -d shop --clean --if-exists --exit-on-error < "$RESTORE"
fi
OUT=$L/first bash "$ROOT/services/keys/together.sh" "$HERE/area.py" "$HERE/plane" >/dev/null
out=$(dc up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in edge:"the edge is ready" deployer:"the deployer is ready" pictures:"is ready" site-events:"is ready" backup:"the backup is ready"; do
  for _ in $(seq 120); do dc logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:}" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-008-${s%%:*}-1"; exit 1
done
at() { local who=$1; shift; bash "$ROOT/base/desk.sh" "$HERE" "$who" "$@" </dev/null; }
if [ -n "${RELEASE:-}" ]; then at mei release run "$RELEASE"   # a rebuild puts the same release back, and the deployer checks it again
elif [ ! -f "$L/release/now.json" ]; then
  at ana release list | grep -w signed | grep -v "not signed" >/dev/null || { at ana release propose "The first release" >/dev/null; at ravi release review last; at ana release wait; }
  at ravi release approve last >/dev/null; at ana release run last
fi
for _ in $(seq 120); do dc logs --no-log-prefix --tail 50 shopfront 2>&1 | grep "the shop is ready" >/dev/null && { echo "the shop is open: https://store.osa.test:8443/"; exit 0; }; sleep 0.5; done
echo "the shop didn't open: docker logs osa-sp-008-shopfront-1"; exit 1
