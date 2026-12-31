#!/usr/bin/env bash
# Builds SP-049 on top of SP-031's monitoring platform. Run again, it repairs what is missing.
#   MODEL=none    uses a small program that stands in for the local model. A machine with less than 7 GB of free memory gets it by itself
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; M=$LAB_HOME/sp-031; L=$LAB_HOME/sp-049; E=$LAB_HOME/evidence/sp-049; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,model,socket,phones/{paul,grace},keys/{service,vendor},state/{gate,register,vendor,model}} "$E"/{gate,service,register,vendor} "$LAB_HOME/models"
cert "$M/people/paul" paul clientAuth DNS:paul.monitoring.osa.test "$M/ca/monitoring"; cert "$KEYS/people/paul" paul clientAuth DNS:paul.people.osa.test   # Paul is the duty lead here
authority "$L/vendor-ca" "model vendor CA"; cert "$L/keys/vendor/vendor" model-vendor.labs.test serverAuth DNS:model-vendor.labs.test "$L/vendor-ca"
[ -f "$L/keys/service/vendor.key" ] || { openssl rand -hex 24 > "$L/keys/service/vendor.key"; echo "VENDOR_KEY=$(cat "$L/keys/service/vendor.key")" > "$L/keys/vendor.env"; }
[ -f "$L/keys/service/archive.key" ] || openssl rand -hex 20 > "$L/keys/service/archive.key"
cp "$M/lab/"{ca,trust,people}.pem "$L/vendor-ca.pem" "$L/lab/"; openssl x509 -in "$M/people/grace.pem" -pubkey -noout > "$L/lab/grace.pub"
python3 -B "$HERE/helpers.py" people "$ROOT/people.json" "$L/people.json"
[ -f "$L/state/vendor/changes.json" ] || cp "$HERE/vendor-changes.json" "$L/state/vendor/changes.json"
# The monitoring platform learns the gate's name, and the signed list gets the AI's row with the manager's signature
echo ai-gate > "$M/lab/more-programs"; python3 -B "$HERE/helpers.py" limits "$M/list/allowed.json" "$M/people/grace-key.pem"
cp "$HERE"/plane/{Dockerfile,*.py} "$L/build/"; out=$(docker build -q -t osa-assist:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
# The model is a file of 5.2 GB. Its hash is part of the approved version
read -r FILE HASH URL < "$HERE/model.txt"
was=$(ls "$L/model" 2>/dev/null | head -1)
if [ "${MODEL:-}" != none ] && [ "$was" != "$FILE" ] && [ "$(awk '/MemAvailable/ {print int($2 / 1048576)}' /proc/meminfo)" -lt 7 ]; then echo "less than 7 GB of memory is free, so a small program stands in for the local model"; MODEL=none; fi
if [ "${MODEL:-}" = none ]; then FILE=player.py; rm -f "$L"/model/*.gguf; cp "$HERE/plane/player.py" "$L/model/"; HASH=$(sha256sum "$L/model/player.py" | cut -d' ' -f1); export LAB_MODEL_IMAGE=osa-assist:lab
else
  if [ ! -f "$LAB_HOME/models/$FILE" ]; then echo "the model comes from its publisher: $FILE, 5.2 GB"; curl -fsSL -o "$LAB_HOME/models/$FILE.part" "$URL"; echo "$HASH  $LAB_HOME/models/$FILE.part" | sha256sum -c --quiet; mv "$LAB_HOME/models/$FILE.part" "$LAB_HOME/models/$FILE"; fi
  rm -f "$L/model/player.py"; [ -f "$L/model/$FILE" ] || ln "$LAB_HOME/models/$FILE" "$L/model/$FILE"; chmod 644 "$L/model/$FILE"
fi
python3 -B "$HERE/helpers.py" first "$L/state/register/versions.json" "$M/people/grace-key.pem" "${FILE%.gguf}" "$FILE" "$HASH"
python3 "$ROOT/services/identity/register.py" SP-049
docker compose -f "$ROOT/labs/SP-031/compose.yaml" exec -T archive sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access assistant --secret "$1" --role user' sh "$(cat "$L/keys/service/archive.key")" </dev/null >/dev/null 2>&1 || true
docker run --rm --network osa-security -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$M/lab:/lab:ro" -v "$M/archive/accounts.json:/keys/accounts.json:ro" -v "$HERE/archive.py:/archive.py:ro" osa-assist:lab python -B /archive.py
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(dc up -d --quiet-pull 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in ai-gate:"the gate is ready" ai-register:"the register is ready" ai-service:"the AI service is ready" vendor:"the model is ready"; do
  for _ in $(seq 160); do dc logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:}" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-049-${s%%:*}-1"; exit 1
done
for _ in $(seq 240); do [ -S "$L/socket/model.sock" ] && docker logs osa-sp-049-model-1 2>&1 | grep "the model is ready\|listening on unix" >/dev/null && break; sleep 0.5; done
# The rule that watches the AI goes the way of every rule: a proposal, a test by the pipeline and a second person
soc() { bash "$ROOT/base/desk.sh" "$HERE" "$@" </dev/null; }
if ! soc yara soc rule list | grep ai-tampering >/dev/null; then
  n=$(soc yara soc rule propose ai-tampering | sed -n 's/.*"pull request": \([0-9]*\).*/\1/p')
  for _ in $(seq 60); do soc omar soc rule review "$n" | grep '"success' >/dev/null && break; sleep 2; done
  soc omar soc rule approve "$n" >/dev/null; soc yara soc rule merge "$n" >/dev/null
fi
for _ in $(seq 150); do grep -q '"ai-tampering"' "$LAB_HOME/evidence/sp-031/register.json" && break; sleep 2; done
echo "the AI is ready: $( [ "$FILE" = player.py ] && echo "a stand-in for the local model" || echo "$FILE" ), without a network"
