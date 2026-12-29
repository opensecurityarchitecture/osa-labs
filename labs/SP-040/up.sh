#!/usr/bin/env bash
# Builds SP-040 as many organisations are today, before the move. `crypto apply after` at Mei's desk makes the move. Run again, it starts from the beginning.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); L=${LAB_HOME:?}/sp-040; E=$LAB_HOME/evidence/sp-040; O=$L/old-system; umask 027
mkdir -p "$L"/{conf,trust/{code,data},served/{www,payments,gateway,code},data,old-system} "$E"/{inventory,logs}
for s in www payments gateway controller; do touch "$E/logs/$s.jsonl" "$E/logs/$s.error.log"; done; touch "$L/served/trust.pem"
out=$(docker build -q --build-arg "PYTHON=$LAB_PYTHON" -t osa-crypto:lab "$HERE/plane" 2>&1) || { echo "$out" | tail -5; exit 1; }
if [ ! -f "$O/server.pem" ]; then   # the old controller, as its supplier shipped it: RSA-2048, and P-256 for the certificates of devices
  new() { openssl req -x509 -nodes -days 3650 -keyout "$1.key" -out "$1.crt" -subj "/O=Old supplier/CN=$2" "${@:3}" 2>/dev/null; }
  new "$O/server" controller.osa.test -newkey rsa:2048 -addext subjectAltName=DNS:controller.osa.test
  new "$O/devices" "devices CA" -newkey ec -pkeyopt ec_paramgen_curve:P-256
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$O/gateway.key" -subj "/O=OSA labs/CN=gateway.osa.test" 2>/dev/null |
    openssl x509 -req -CA "$O/devices.crt" -CAkey "$O/devices.key" -days 365 -out "$O/gateway.crt" 2>/dev/null
  cat "$O/gateway.key" "$O/gateway.crt" > "$L/served/gateway/device.pem"; cp "$O/server.crt" "$L/served/gateway/controller-ca.pem"
  cp "$O/devices.crt" "$O/devices.pem"; cat "$O/server.key" "$O/server.crt" > "$O/server.pem"
fi
desk() { bash "$ROOT/base/desk.sh" "$HERE" "$@" </dev/null; }
desk mei crypto apply before
out=$(docker compose -f "$HERE/compose.yaml" up -d --quiet-pull 2>&1) || { echo "$out" | tail -3; exit 1; }
[ -n "$(ls "$L/data/backups" 2>/dev/null)" ] || for _ in 1 2 3; do desk ana crypto backup; done
rm -rf "$L/data/installed" "$L/data/releases"; desk ana crypto sign 1.0; desk ana crypto install 1.0
for _ in $(seq 40); do desk mei crypto scan 2>/dev/null && exit 0; sleep 0.5; done
echo "the services don't answer: docker logs osa-sp-040-www-1"; exit 1
