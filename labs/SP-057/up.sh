#!/usr/bin/env bash
# Builds SP-057: the shared key service and identity service first, then the database and the two services that use them.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-057; export KEYS
bash "$ROOT/services/keys/up.sh"; bash "$ROOT/services/identity/up.sh"
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{db,first,rules} "$LAB_HOME/evidence/sp-057"
cp "$C/ca.pem" "$L/ca.pem"; chmod 755 "$L" "$L/rules"; chmod 644 "$L/ca.pem"; chmod 777 "$LAB_HOME/evidence/sp-057"
cert "$L/db/db" db.osa.test serverAuth DNS:db.osa.test
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(docker build -q --build-arg "PYTHON=$LAB_PYTHON" -t osa-service:lab "$HERE/app" 2>&1) || { echo "$out" | tail -5; exit 1; }
fresh=; docker volume inspect osa-sp-057_shop >/dev/null 2>&1 || fresh=1
dc up -d --quiet-pull db >/dev/null 2>&1 || { dc up -d db 2>&1 | tail -3; exit 1; }
for _ in $(seq 60); do docker exec osa-sp-057-db-1 pg_isready -q -h 127.0.0.1 -p 5432 2>/dev/null && break; sleep 0.5; done
if [ -n "$fresh" ]; then
  # A first password for the key service's own account. The key service changes it at once, so this one is never used again.
  openssl rand -hex 24 > "$L/first/password"
  printf "ALTER ROLE keys PASSWORD '%s';\n" "$(cat "$L/first/password")" | docker exec -i osa-sp-057-db-1 psql -q -U postgres shop
fi
docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$KEYS/certs:/keys/certs:ro" -v "$KEYS/people:/keys/people:ro" \
  -v "$L/first:/first" -v "$HERE/setup.py:/setup.py:ro" "$LAB_PYTHON" python /setup.py
python3 "$ROOT/services/identity/register.py" SP-057
out=$(dc up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for _ in $(seq 60); do docker logs --since 20s osa-sp-057-orders-1 2>&1 | grep "'records': 25" >/dev/null && { echo "the orders service reads its 25 records"; exit 0; }; sleep 1; done
echo "the orders service gets no records: docker logs osa-sp-057-orders-1"; exit 1
