#!/usr/bin/env bash
# Builds SP-016 on top of SP-017's zones: a second firewall, a DMZ with one server for each job, and the two applications they serve.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-016; E=$LAB_HOME/evidence/sp-016; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,build,lists,accept,zones/{ours,internet,work},keys/{front,mail-in,mail-out,web-proxy,resolver,mailbox,enquiries,shipper,dmz-logs,internet},log/{front,mail-in,mail-out,web-proxy,resolver,name-server,mailbox},buffer/{front,mail-in,mail-out,web-proxy,resolver,name-server},state/outer} "$E"/{outer,enquiries,records,alerts,internet}
chmod 775 "$L/log/front"   # the firewall image has an account of its own, and writes here as a member of the group
for who in lea ana mei omar noor nils; do cert "$KEYS/people/$who" "$who" clientAuth "DNS:$who.people.osa.test"; done
for name in front mail-in mail-out mailbox enquiries; do cert "$L/keys/$name/$name" "$name.osa.test" serverAuth,clientAuth "DNS:$name.osa.test"; done
for name in web-proxy dmz-logs; do cert "$L/keys/$name/$name" "$name.osa.test" serverAuth "DNS:$name.osa.test"; done
cert "$L/keys/shipper/shipper" shipper.osa.test clientAuth DNS:shipper.osa.test
chmod 640 "$L"/keys/front/front*.pem   # read by the image's own account, as a member of the group
# The proxy opens TLS with an authority that the application's server trusts, and nobody else does. The internet has an authority of its own
[ -f "$L/keys/web-proxy/inspect-ca.pem" ] || authority "$L/keys/web-proxy/inspect-ca" "inspection CA"
[ -f "$L/keys/internet/ca.pem" ] || authority "$L/keys/internet/ca" "internet CA"
for site in supplier unlisted broken; do cert "$L/keys/internet/$site.test" "$site.test" serverAuth "DNS:$site.test" "$L/keys/internet/ca"; done
if [ ! -f "$L/keys/internet/expired.test.pem" ]; then
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout "$L/keys/internet/expired.test-key.pem" -out "$L/zones/work/expired.csr" -subj "/CN=expired.test" 2>/dev/null
  openssl x509 -req -in "$L/zones/work/expired.csr" -CA "$L/keys/internet/ca.pem" -CAkey "$L/keys/internet/ca-key.pem" -not_before 20250101000000Z -not_after 20250201000000Z -extfile <(echo "subjectAltName=DNS:expired.test") -out "$L/keys/internet/expired.test.pem" 2>/dev/null \
    || docker run --rm -u "$LAB_UID:$LAB_GID" -v "$L:/l" osa-zones:lab openssl x509 -req -in /l/zones/work/expired.csr -CA /l/keys/internet/ca.pem -CAkey /l/keys/internet/ca-key.pem -not_before 20250101000000Z -not_after 20250201000000Z -out /l/keys/internet/expired.test.pem 2>/dev/null
fi
cp "$LAB_HOME"/sp-017/lab/* "$L/lab/"; cp "$L/keys/internet/ca.pem" "$L/lab/internet-ca.pem"; cp "$L/keys/web-proxy/inspect-ca.pem" "$L/lab/inspect-ca.pem"
chmod -R a+rX "$L/lab"   # certificates of authorities alone, which anybody may read
print() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
print "$L/keys/front/front.pem" | tr -d : | tr '[:upper:]' '[:lower:]' > "$L/accept/front"
echo "$(print "$L/keys/mail-in/mail-in.pem") mail-in" > "$L/accept/relays"; echo "$(print "$L/keys/mailbox/mailbox.pem") mailbox" > "$L/accept/mailbox"
printf 'supplier.test\nbroken.test\nexpired.test\n' > "$L/lists/office"; printf 'supplier.test\nexpired.test\n' > "$L/lists/server"
cp "$HERE"/plane/* "$L/build/"; out=$(docker build -q -t osa-dmz:lab "$L/build" 2>&1) || { echo "$out" | tail -5; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-016
docker run --rm --network none -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L:/l" -v "$HERE/zones.sh:/zones.sh:ro" --tmpfs /tmp:mode=1777 osa-dmz:lab sh /zones.sh
echo https://outer-firewall.osa.test:8445 > "$LAB_HOME/sp-017/walls/outer"
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
ready() { for _ in $(seq 240); do dc logs --no-log-prefix "$1" 2>&1 | grep "${2:-$1 is ready}" >/dev/null && return; sleep 0.5; done; echo "$1 isn't ready: docker logs osa-sp-016-$1-1"; exit 1; }
out=$(dc up -d --quiet-pull 2>&1) || { echo "$out" | tail -3; exit 1; }
ready outer-firewall
docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$HERE/network:/network:ro" \
  -v "$KEYS/people:/people:ro" osa-dmz:lab python -B /register.py
for s in mail-in web-proxy resolver mail-out name-server mailbox enquiries internet dmz-watch; do ready "$s"; done
for _ in $(seq 60); do   # until both firewalls have the DMZ's rules, and a page comes through them
  docker run --rm --network osa-outside -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" osa-dmz:lab python -c 'import ssl, urllib.request as u; u.urlopen("https://front.osa.test:8443/", context=ssl.create_default_context(cafile="/lab/ca.pem"), timeout=3)' 2>/dev/null && { echo "the DMZ is ready, behind two firewalls: https://front.osa.test:8443"; exit 0; }
  sleep 1
done
echo "no page comes through the DMZ: docker logs osa-sp-016-front-1"; exit 1
