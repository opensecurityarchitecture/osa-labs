#!/bin/sh
# Writes the zones of the lab's name servers, and signs the supplier's. Runs once, in the DMZ's own image.
set -eu
at() { awk -v name="$1.osa.test" '$2 == name {print $1}' /etc/hosts; }
zone() { printf '$TTL 60\n%s. IN SOA ns.%s. mail.%s. 1 60 60 86400 60\n%s. IN NS ns.%s.\nns.%s. IN A %s\n%s. IN A %s\n' "$1" "$1" "$1" "$1" "$1" "$1" "$2" "$1" "$2"; }
[ -f /l/zones/internet/broken.test ] && exit 0
cd /l/zones/work
for z in supplier.test unlisted.test expired.test broken.test; do zone "$z" "$(at internet)" > "$z"; done
# Our public names, and none of the internal ones
{ zone osa.test "$(at name-server)" | sed '$d'; for name in front mail-in; do echo "$name.osa.test. IN A $(at $name)"; done; } > /l/zones/ours/osa.test
: > /l/keys/resolver/anchors
for z in supplier.test broken.test; do
  key=$(dnssec-keygen -q -a ECDSAP384SHA384 -f KSK "$z"); cat "$key.key" >> "$z"; cat "$key.key" >> /l/keys/resolver/anchors
  dnssec-signzone -q -z -N keep -o "$z" -f "$z.signed" "$z" "$key" >/dev/null
done
cp supplier.test.signed /l/zones/internet/supplier.test; cp unlisted.test expired.test /l/zones/internet/
# The second one is changed after it was signed, as an attacker on the way would do
sed "s/^broken.test.*IN A .*/broken.test. 60 IN A 203.0.113.99/; s/^\([[:space:]]*\)\(60[[:space:]]*\)\{0,1\}\(IN \)\{0,1\}A[[:space:]].*/\1 60 IN A 203.0.113.99/" broken.test.signed > /l/zones/internet/broken.test
