#!/usr/bin/env bash
# Builds SP-038 on top of SP-057. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-038; E=$LAB_HOME/evidence/sp-038; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab/maker,build,maker,news,first,keys/{greeting,maker,feeds},state/{findings,patch}} "$E/copies"
while read -r name; do mkdir -p "$L/state/$name"; done < <(python3 -c 'import json, sys; print(*[n for n, h in json.load(open(sys.argv[1])).items() if h["ring"]], sep="\n")' "$HERE/estate.json")
for who in mei omar ines noor grace paul; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
cert "$L/keys/greeting/greeting" greeting.osa.test serverAuth DNS:greeting.osa.test
cert "$L/keys/maker/site" maker.labs.test serverAuth DNS:maker.labs.test; cert "$L/keys/feeds/site" feeds.labs.test serverAuth DNS:feeds.labs.test
cat "$C/ca.pem" "$C/identity-root.pem" > "$L/lab/trust.pem"
# The maker's key stays out of every container of ours. We hold the public half
for who in maker stranger; do [ -f "$L/first/$who.key" ] || openssl ecparam -name prime256v1 -genkey -noout -out "$L/first/$who.key"; done
openssl ec -in "$L/first/maker.key" -pubout -out "$L/lab/maker/maker.pub" 2>/dev/null
[ -f "$L/news/flaws.json" ] || cp "$HERE"/news/*.json "$L/news/"
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q -t osa-patch:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
[ -f "$L/maker/lab-greeting-1.6.0.apk" ] || docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp:mode=1777 -u "$LAB_UID:$LAB_GID" \
  -v "$HERE/maker:/maker:ro" -v "$L/first:/keys:ro" -v "$L/maker:/out" --entrypoint sh osa-patch:lab /maker/make.sh
python3 "$ROOT/services/identity/register.py" SP-038
out=$(docker compose -f "$HERE/compose.yaml" up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
out=$(docker compose -f "$HERE/compose.yaml" --profile forgotten create new-1 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in maker feeds findings patch scanner greeting press web-1 web-2 app-1 app-2 app-3 ring-1 ring-2; do
  for _ in $(seq 240); do docker compose -f "$HERE/compose.yaml" logs --no-log-prefix "$s" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.5; done; echo "$s isn't ready: docker logs osa-sp-038-$s-1"; exit 1
done
for _ in $(seq 60); do   # every system has its first version, and has said so
  python3 - "$L/state/findings/findings.json" "$HERE/estate.json" <<'PY' && { echo "seven systems report what they run. The findings: ./lab as mei patches list"; exit 0; }
import json, sys
try:
    have = json.load(open(sys.argv[1]))["systems"]
except (OSError, ValueError):
    sys.exit(1)
sys.exit(not all((have[n].get("running") or {}).get("lab-greeting") for n, h in json.load(open(sys.argv[2])).items() if h["ring"]))
PY
  sleep 2
done
echo "the systems don't report: docker logs osa-sp-038-web-1"; exit 1
