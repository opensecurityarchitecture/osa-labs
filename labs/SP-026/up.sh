#!/usr/bin/env bash
# Builds SP-026 on top of SP-008's shop. The card systems get a zone, keys and a log of their own.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-026; E=$LAB_HOME/evidence/sp-026; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,first,page,list,state,terminals/{T-1001,T-1002},bank,keys/{checkout,card-payments,vault-db,bank},archive/{keys,log,data/{buckets,versions,iam}}} "$E"/{till,bank,log,watch}
for who in ines paul omar; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
cert "$L/keys/checkout/checkout" checkout.osa.test serverAuth DNS:checkout.osa.test; cert "$L/archive/keys/card-archive" card-archive.osa.test serverAuth DNS:card-archive.osa.test
cert "$L/keys/vault-db/db" vault-db.osa.test serverAuth DNS:vault-db.osa.test; cp "$C/ca.pem" "$L/keys/vault-db/ca.pem"
authority "$L/bank/ca" "bank CA"   # the bank trusts the certificates that it issued, and no others
cert "$L/keys/bank/bank" bank.osa.test serverAuth DNS:bank.osa.test "$L/bank/ca"; cert "$L/keys/card-payments/merchant" "merchant 1001" clientAuth DNS:merchant-1001.osa.test "$L/bank/ca"
for at in bank card-payments; do cp "$L/bank/ca.pem" "$L/keys/$at/bank-ca.pem"; done
cp "$C/ca.pem" "$L/lab/ca.pem"; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"
cp "$HERE"/page/*.{html,js,css} "$L/page/"   # always, so that `up` puts a changed page right
for t in T-1001 T-1002; do [ -f "$L/terminals/$t/key.pem" ] || openssl ecparam -name secp384r1 -genkey -noout -out "$L/terminals/$t/key.pem"; done
python3 - "$L" <<'PY'
import json, pathlib, subprocess, sys
at = pathlib.Path(sys.argv[1])
where = {"T-1001": "The counter by the door", "T-1002": "The counter at the back"}
public = {t: subprocess.run(["openssl", "ec", "-in", str(at / "terminals" / t / "key.pem"), "-pubout"], capture_output=True, text=True, check=True).stdout for t in where}
(at / "list/terminals.json").write_text(json.dumps({t: {"where": where[t], "key": public[t]} for t in where}, indent=1))
PY
if [ ! -f "$L/archive/accounts.json" ]; then
  keeper=$(openssl rand -hex 24) writer=$(openssl rand -hex 24) reader=$(openssl rand -hex 24)
  printf '{"keeper": "%s", "writer": "%s", "reader": "%s"}\n' "$keeper" "$writer" "$reader" > "$L/archive/accounts.json"
  printf 'ROOT_ACCESS_KEY=keeper\nROOT_SECRET_KEY=%s\n' "$keeper" > "$L/archive/keeper.env"; echo "WRITER_KEY=$writer" > "$L/archive/writer.env"; echo "$reader" > "$L/archive/reader.key"
fi
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q -t osa-cards:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-026
echo card-payments > "$LAB_HOME/sp-008/keys/shopfront/readers"
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
fresh=; docker volume inspect osa-sp-026_vault >/dev/null 2>&1 || fresh=1
out=$(dc up -d --quiet-pull vault-db card-archive 2>&1) || { echo "$out" | tail -3; exit 1; }
for _ in $(seq 120); do docker exec osa-sp-026-vault-db-1 pg_isready -q -h 127.0.0.1 -p 5432 2>/dev/null && break; sleep 0.5; done
if [ -n "$fresh" ]; then   # a first password for the key service's own account, which the key service changes at once
  openssl rand -hex 24 > "$L/first/password"
  printf "ALTER ROLE keys PASSWORD '%s';\n" "$(cat "$L/first/password")" | docker exec -i osa-sp-026-vault-db-1 psql -q -U postgres vault
fi
OUT=$L/first bash "$ROOT/services/keys/together.sh" "$HERE/area.py" "$HERE/plane" >/dev/null
for who in writer reader; do
  dc exec -T card-archive sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access "$1" --secret "$2" --role user' sh "$who" "$(sed -n "s/.*\"$who\": \"\([0-9a-f]*\)\".*/\1/p" "$L/archive/accounts.json")" </dev/null >/dev/null 2>&1 || true
done
docker run --rm --network osa-security -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/archive/accounts.json:/keys/accounts.json:ro" -v "$HERE/archive.py:/archive.py:ro" osa-cards:lab python -B /archive.py
out=$(dc up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in checkout:"the payment page is ready" card-payments:"the payment service is ready" vault:"the vault is ready" counter:"the till is ready" bank:"the bank is ready" card-log:"the card log is ready" page-watch:"the page watch is ready"; do
  for _ in $(seq 120); do dc logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:}" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-026-${s%%:*}-1"; exit 1
done
echo "the payment page is open: https://checkout.osa.test:8443/pay/1 for order 1 of the shop"
