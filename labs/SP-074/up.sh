#!/usr/bin/env bash
# Builds SP-074. Everything a site needs to start is made here, before anybody needs it: its certificates, its keys and its settings.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-074; E=$LAB_HOME/evidence/sp-074; export KEYS
. "$ROOT/services/certs.sh"
mkdir -p "$L"/{lab,run,code,codes,sites/{north,south},first/{db,movers,keys},spool/{north-a,north-b,south-a,south-b,failover,site-code,copies},state/{failover,site-code},data/{keys-north,keys-south,copies,vault/{buckets,versions,iam}},vault,devices/{lea,kit},phones/{omar,mei,ines,noor,idris},movers,safe/{north,south},build,build-db} "$E"/{log,firm,keys-north,keys-south}
for who in mei ines omar noor; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
authority "$L/sites-ca" "sites CA"; authority "$L/lease-ca" "lease CA"; authority "$L/other-ca" "another CA"
cp "$L/sites-ca.pem" "$L/lab/sites-ca.pem"; cat "$C/ca.pem" "$L/sites-ca.pem" > "$L/lab/trust.pem"; cp "$C/ca.pem" "$L/lab/ca.pem"
site() { # folder, common name, DNS name
  mkdir -p "$L/keys/$1"; cert "$L/keys/$1/me" "$2" serverAuth,clientAuth "$3" "$L/sites-ca"; }
for s in north south; do
  site "keys-$s" "keys-$s" "DNS:keys-$s.osa.test,DNS:localhost"; site "help-$s" "help-$s" "DNS:site-help-$s.osa.test"
  [ -f "$L/keys/keys-$s/unlock.key" ] || openssl rand -out "$L/keys/keys-$s/unlock.key" 32
  for c in a b; do site "booking-$s-$c" "booking-$s-$c" "DNS:booking-$s-$c.osa.test"; done
done
for p in failover site-code site-log copies copy-vault payment-firm check-1 check-2 check-3; do site "$p" "$p" "DNS:$p.osa.test"; done
[ -f "$L/patroni.key" ] || openssl rand -hex 24 > "$L/patroni.key"; cp "$L/patroni.key" "$L/keys/failover/patroni.key"
for d in north-a north-b south; do
  site "db-$d" "db-$d" "DNS:bookings-db-$d.osa.test"; cp "$L/patroni.key" "$L/keys/db-$d/patroni.key"
  cert "$L/keys/db-$d/copy" "copy-$d" clientAuth "DNS:bookings-db-$d.osa.test" "$L/sites-ca"
  cert "$L/keys/db-$d/lease" "db-$d" clientAuth "DNS:bookings-db-$d.osa.test" "$L/lease-ca"; cp "$L/lease-ca.pem" "$L/keys/db-$d/lease-ca.pem"
done
for s in north south third; do mkdir -p "$L/keys/lease-$s"; cert "$L/keys/lease-$s/lease" "lease-$s" serverAuth,clientAuth "DNS:lease-$s.osa.test" "$L/lease-ca"; cp "$L/lease-ca.pem" "$L/keys/lease-$s/"; done
site director director DNS:bookings.osa.test; cert "$L/keys/director/bookings" bookings.osa.test serverAuth DNS:bookings.osa.test
for f in director:me bookings:bookings; do cat "$L/keys/director/${f#*:}.pem" "$L/keys/director/${f#*:}-key.pem" > "$L/keys/director/${f%%:*}-both.pem"; done
for who in mei-critical ines-critical; do   # a second account each, with a key for moves. In real life it stays on a hardware key
  mkdir -p "$L/movers/$who"; cert "$L/movers/$who/me" "$who" clientAuth "DNS:$who.people.osa.test"
  [ -f "$L/movers/$who/move-key.pem" ] || openssl ecparam -name secp384r1 -genkey -noout -out "$L/movers/$who/move-key.pem"
  openssl ec -in "$L/movers/$who/move-key.pem" -pubout -out "$L/first/movers/$who.pub" 2>/dev/null
done
python3 - "$L" <<'PY'
import base64, hashlib, json, pathlib, secrets, sys
at = pathlib.Path(sys.argv[1])
if not (at / "codes/codes.json").exists():
    codes, lines = {}, []
    for name in ("lea", "probe"):
        password, salt, codes[name] = secrets.token_urlsafe(12), secrets.token_hex(8), base64.b32encode(secrets.token_bytes(20)).decode()
        lines.append(f"insert into customers values ('{name}', '{salt}', '{hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**13, r=8, p=1).hex()}');")
        if name == "lea":
            (at / "devices/lea/me.json").write_text(json.dumps({"name": name, "password": password, "secret": codes[name]}))
        else:
            (at / "codes/probe").write_text(f"{password} {codes[name]}")
    (at / "first/db/customers.sql").write_text("\n".join(lines) + "\n")
    (at / "codes/codes.json").write_text(json.dumps(codes))
if not (at / "vault/accounts.json").exists():
    keys = {who: secrets.token_hex(24) for who in ("keeper", "writer")}
    (at / "vault/accounts.json").write_text(json.dumps(keys))
    (at / "vault/keeper.env").write_text(f"ROOT_ACCESS_KEY=keeper\nROOT_SECRET_KEY={keys['keeper']}\n")
    (at / "vault/writer.env").write_text(f"WRITER_KEY={keys['writer']}\n")
PY
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
quiet() { local out; out=$("$@" 2>&1) || { grep -i "error\|failed" <<<"$out" || tail -5 <<<"$out"; exit 1; }; }
cp "$HERE"/plane/* "$L/build/"; cp "$HERE"/database/* "$HERE"/plane/{common,s3,copies}.py "$LAB_HOME/bin/etcd" "$L/build-db/"
quiet docker build -q --build-arg "PYTHON=$LAB_PYTHON" -t osa-booking:lab "$L/build" & a=$!
quiet docker build -q --build-arg "POSTGRES=$LAB_POSTGRES" --build-arg "LAB_UID=$LAB_UID" --build-arg "LAB_GID=$LAB_GID" -t osa-bookings-db:lab "$L/build-db" & b=$!
wait $a && wait $b || exit 1
[ -f "$L/code/version" ] || cp "$HERE/code/version" "$L/code/"; cp "$HERE"/code/*.json "$L/code/"
docker run --rm osa-booking:lab cat /patches > "$L/code/patches"
for s in north south; do [ -f "$L/sites/$s/settings.json" ] || cp "$L/code/settings.json" "$L/sites/$s/"; for c in a b; do [ -f "$L/sites/$s/$c.version" ] || cp "$L/code/version" "$L/sites/$s/$c.version"; done; done
quiet dc up -d --quiet-pull lease-north lease-south lease-third keys-north keys-south copy-vault site-log
if [ ! -f "$L/keys-done" ] && [ ! -f "$L/first/keys/tokens.b64" ]; then   # the same two keys for both sites. Set-up makes them, hands them over, and deletes them
  openssl rand 32 | base64 -w0 > "$L/first/keys/bookings.b64"; openssl ecparam -name secp384r1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -outform DER | base64 -w0 > "$L/first/keys/tokens.b64"
fi
for s in north south; do
  docker run --rm --network "container:osa-sp-074-keys-$s-1" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --tmpfs /tmp:mode=1777 -e HOME=/tmp -e "SITE=$s" -v "$L/lab:/lab:ro" -v "$L/first/keys:/first:ro" -v "$L/safe/$s:/safe" -v "$HERE/sitekeys/first.sh:/first.sh:ro" \
    --entrypoint sh "$(sed -n 's/^ *image: \(openbao.*\)/\1/p' "$HERE/compose.yaml")" /first.sh
done
rm -f "$L"/first/keys/*; touch "$L/keys-done"
dc exec -T copy-vault sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access writer --secret "$1" --role user' sh "$(sed 's/^WRITER_KEY=//' "$L/vault/writer.env")" >/dev/null 2>&1 || true
docker run --rm --network osa-recovery -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/vault/accounts.json:/accounts.json:ro" -v "$HERE/vault.py:/vault.py:ro" osa-booking:lab python -B /vault.py
quiet dc up -d db-north-a
for _ in $(seq 120); do docker exec osa-sp-074-db-north-a-1 psql -h /tmp -U postgres -Atc "select count(*) from customers" bookings 2>/dev/null | grep -x 2 >/dev/null && break; sleep 0.5; done
quiet dc up -d
for s in booking-north-a:"is ready" booking-north-b:"is ready" booking-south-a:"is ready" booking-south-b:"is ready" failover:"failover control is ready" site-code:"as the code has them" copies:"a full copy is in the store" payment-firm:"is ready"; do
  for _ in $(seq 160); do dc logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:}" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-074-${s%%:*}-1"; exit 1
done
for _ in $(seq 120); do docker run --rm --network osa-admin -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -u "$LAB_UID:$LAB_GID" -v "$L/lab:/lab:ro" -v "$KEYS/people/mei.pem:/keys/me.pem:ro" -v "$KEYS/people/mei-key.pem:/keys/me-key.pem:ro" osa-booking:lab failover status 2>/dev/null \
  | python3 -c 'import json, sys; s = json.load(sys.stdin); sys.exit(not (len(s["databases"]) == 3 and "sync_standby" in str(s["databases"]) and "streaming" in s["databases"]["south"] and list(s["outside checks"].values()) == ["good"] * 3))' 2>/dev/null && { touch "$L/finished"; break; }; sleep 1; done
[ -f "$L/finished" ] || { echo "the service isn't well yet: ./lab as mei failover status"; exit 1; }
echo "the booking service is open: https://bookings.osa.test:8443, from North. South stands by"
