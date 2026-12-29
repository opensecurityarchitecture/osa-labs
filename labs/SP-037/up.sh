#!/usr/bin/env bash
# Builds SP-037 on top of SP-057, whose key service signs the certificates. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-037; E=$LAB_HOME/evidence/sp-037; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{broker,suppliers,state,authorities,emergency,known,tom} "$E"/{access,recordings,systems}
sudo rmdir "$L/known/hosts" 2>/dev/null || true   # Docker makes a folder here when somebody opens a desk before this file is there
cert "$KEYS/people/noor" noor clientAuth DNS:noor.people.osa.test
key() { [ -f "$1" ] || ssh-keygen -q -t ecdsa -b 384 -N '' -C "$2" -f "$1"; }
OUT=$L/authorities bash "$ROOT/services/keys/together.sh" "$HERE/area.py" "$HERE/plane"
# Each system trusts the signing key of its own tier. The name on a certificate has to be the system's own
key "$L/emergency/ca" "emergency access"; : > "$L/broker/known_hosts"
while read -r system tier; do
  D=$L/systems/$system; mkdir -p "$D/principals"; key "$D/host" "$system"; cp "$L/authorities/tier-$tier.pub" "$D/tier.pub"; cp "$L/emergency/ca.pub" "$D/emergency.pub"
  echo "$system" > "$D/principals/admin"; echo "scan-$system" > "$D/principals/root"; echo emergency > "$D/principals/emergency"
  echo "$system.osa.test $(cut -d' ' -f1,2 "$D/host.pub")" >> "$L/broker/known_hosts"; touch "$E/systems/$system.log"
  chmod 755 "$D" "$D/principals"; chmod 644 "$D"/principals/* "$D"/*.pub "$E/systems/$system.log"   # SSH reads the names as the account that signs in
done < <(sed -n 's/^ *"\([a-z0-9-]*\)": {"tier": \([0-2]\),.*/\1 \2/p' "$HERE/plane/policy.json")
# Two emergency accounts, each on a card in its own safe. The key that signed them then belongs in a third
for who in nia sol; do
  D=$L/emergency/$who; mkdir -p "$D"; key "$D/key" "emergency $who"
  [ -f "$D/key-cert.pub" ] || ssh-keygen -q -s "$L/emergency/ca" -I "emergency-$who" -n emergency -V +90d "$D/key.pub"
done
key "$L/broker/host" broker; cp "$L/authorities/broker.pub" "$L/broker/ca.pub"; { echo "broker.osa.test $(cut -d' ' -f1,2 "$L/broker/host.pub")"; cat "$L/broker/known_hosts"; } > "$L/known/hosts"
key "$L/tom/key" tom; cp "$L/tom/key.pub" "$L/suppliers/tom.pub"; cat "$L"/suppliers/*.pub > "$L/broker/suppliers"
printf 'root:x:0:0:root:/root:/sbin/nologin\nopen:x:%s:%s:open:/tmp:/bin/sh\n' "$LAB_UID" "$LAB_GID" > "$L/passwd"
made() { local out; out=$(docker build -q "$@" 2>&1) || { echo "$out" | tail -5; exit 1; }; }
made -t osa-access:lab "$HERE/plane"; made --build-arg "PYTHON=$LAB_PYTHON" -t osa-system:lab "$HERE/system"
python3 "$ROOT/services/identity/register.py" SP-037
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(dc up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in access:"the request service is ready" recordings:"the recording store is ready" scan:"the scan runs"; do
  for _ in $(seq 60); do dc logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:}" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-037-${s%%:*}-1"; exit 1
done
echo "the request service, the broker and the recording store are ready"
