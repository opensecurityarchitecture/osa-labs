#!/usr/bin/env bash
# Builds SP-031 on top of SP-057 and SP-058, with the virtual SOC as its detection engine. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-031; E=$LAB_HOME/evidence/sp-031; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,list,people,ca,ssh,indexer,access/{laptop-2,billing},keys/case,archive/{keys,data/{buckets,versions,iam}},logs/{laptop-2,billing,archive},buffer/{laptop-2,billing,archive,collector},state/{laptop-2,billing,isolation,console,automation,pipeline,cases},phones/{omar,yara,mei}} "$E/state"
# The monitoring platform has a certificate authority of its own for its people. The company's opens nothing here
authority "$L/ca/monitoring" "monitoring CA"
for who in omar yara grace mei; do cert "$L/people/$who" "$who" clientAuth "DNS:$who.monitoring.osa.test" "$L/ca/monitoring"; done
for who in omar yara grace mei; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
for name in laptop-2-log billing-log archive-log; do cert "$L/keys/$name" "$name" clientAuth "DNS:$name.osa.test"; done
cert "$L/keys/collector" collector serverAuth,clientAuth DNS:collector.osa.test; cert "$L/archive/keys/archive" archive.osa.test serverAuth DNS:archive.osa.test
cp "$C/ca.pem" "$L/lab/ca.pem"; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"; cat "$L/lab/trust.pem" "$L/ca/monitoring.pem" > "$L/lab/people.pem"
sed "s/NET\./$LAB_NET./" "$HERE/inventory.json" > "$L/inventory.json"
# The queue signs each case, and Grace signs the list of what a machine may do alone
[ -f "$L/keys/case/case-key.pem" ] || openssl ecparam -name secp384r1 -genkey -noout -out "$L/keys/case/case-key.pem"
openssl ec -in "$L/keys/case/case-key.pem" -pubout -out "$L/lab/case.pub" 2>/dev/null; openssl x509 -in "$L/people/grace.pem" -pubkey -noout > "$L/lab/manager.pub"
if [ ! -f "$L/list/allowed.sig" ]; then cp "$HERE/allowed.json" "$L/list/"; openssl dgst -sha384 -sign "$L/people/grace-key.pem" "$L/list/allowed.json" | base64 -w0 > "$L/list/allowed.sig"; fi
# Mei signs in to both machines, and Ana to the laptop
for who in mei ana; do [ -f "$L/ssh/$who" ] || ssh-keygen -q -t ed25519 -N '' -C "$who" -f "$L/ssh/$who"; printf 'root:x:0:0::/root:/bin/sh\n%s:x:%s:%s::/tmp:/bin/sh\n' "$who" "$LAB_UID" "$LAB_GID" > "$L/ssh/passwd-$who"; done
cp "$L/ssh/mei.pub" "$L/access/billing/mei"; cp "$L/ssh/mei.pub" "$L/access/laptop-2/mei"; cp "$L/ssh/ana.pub" "$L/access/laptop-2/ana"; chmod 755 "$L"/access "$L"/access/*; chmod 644 "$L"/access/*/*
# A key for each use of the archive: one writes, two read, and the keeper runs it
if [ ! -f "$L/archive/accounts.json" ]; then
  k() { openssl rand -hex 20; }; keeper=$(k) collector=$(k) reader=$(k) hunter=$(k)
  printf '{"keeper": "%s", "collector": "%s", "reader": "%s", "hunter": "%s"}\n' "$keeper" "$collector" "$reader" "$hunter" > "$L/archive/accounts.json"
  printf 'ROOT_ACCESS_KEY=keeper\nROOT_SECRET_KEY=%s\n' "$keeper" > "$L/archive/keeper.env"; printf 'AWS_ACCESS_KEY_ID=collector\nAWS_SECRET_ACCESS_KEY=%s\n' "$collector" > "$L/archive/collector.env"
  printf 'READER=reader\nREADER_KEY=%s\n' "$reader" > "$L/archive/reader.env"; echo "$hunter" > "$L/archive/hunter.key"
fi
: >> "$E/events.jsonl"; bash "$ROOT/soc/up.sh"
cp "$LAB_HOME/soc/certs/ca.crt" "$L/lab/indexer-ca.pem"; python3 "$HERE/indexer.py"
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q -t osa-monitor:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-031
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(dc up -d --quiet-pull archive 2>&1) || { echo "$out" | tail -3; exit 1; }
for who in collector reader hunter; do
  dc exec -T archive sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access "$1" --secret "$2" --role user' sh "$who" "$(sed -n "s/.*\"$who\": \"\([0-9a-f]*\)\".*/\1/p" "$L/archive/accounts.json")" </dev/null >/dev/null 2>&1 || true
done
docker run --rm --network osa-security -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/archive/accounts.json:/keys/accounts.json:ro" -v "$HERE/archive.py:/archive.py:ro" osa-monitor:lab python -B /archive.py
docker run --rm --network container:osa-sp-058-code-1 -v "$HERE/detections:/detections:ro" -v "$HERE/rules_repo.py:/rules_repo.py:ro" -v "$ROOT/labs/SP-058:/sp-058:ro" "$LAB_PYTHON" python -B /rules_repo.py
out=$(dc up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in laptop-2 billing arrivals isolation console automation cases platform-watch rules-pipeline; do
  for _ in $(seq 600); do dc logs --no-log-prefix "$s" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.5; done; echo "$s isn't ready: docker logs osa-sp-031-$s-1"; exit 1
done
for m in laptop-2 billing; do echo "$m.osa.test $(dc exec -T "$m" cat /state/host_key.pub </dev/null)"; done > "$L/lab/known_hosts"
echo "the monitoring platform is ready. Its rules came from security/detections"
