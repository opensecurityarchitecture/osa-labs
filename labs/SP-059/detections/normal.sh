#!/usr/bin/env bash
# An ordinary day: customers use the shop, and the team releases a change through Git. Nothing here should set off a rule.
# usage: normal.sh <seconds>
end=$((SECONDS + ${1:-600})); half=$((SECONDS + ${1:-600} / 2)); released=
here=$(cd "$(dirname "$0")/.." && pwd); new=$(mktemp -d)
ip=$(kubectl get node osa-worker -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
port=$(kubectl -n ingress get svc entrance-istio -o jsonpath='{.spec.ports[?(@.port==443)].nodePort}')
release() { flux push artifact oci://localhost:5001/deploy/shop:latest --path "$1" --source osa-labs --revision "lab@sha1:$(cat "$1"/* | sha1sum | cut -d' ' -f1)" --insecure-registry >/dev/null 2>&1 || echo "the release failed"; }
good=0; all=0
while [ $SECONDS -lt $end ]; do
  if [ -z "$released" ] && [ $SECONDS -ge $half ]; then
    cp "$here"/teams/shop/* "$new/"; sed -i "s/^kind: Deployment$/&\n# released $(date +%s)/; s/replicas: 2/replicas: 3/" "$new"/*; release "$new"; released=yes
  fi
  curl -s -m 8 --resolve "shop.lab.test:$port:$ip" --cacert "$LAB_HOME/keys/entrance.crt" "https://shop.lab.test:$port/" | grep -q '"records"' && good=$((good + 1)); all=$((all + 1)); sleep 2
done
echo "$good of $all pages answered; replicas after the release: $(kubectl -n team-shop get deploy -o jsonpath='{.items[*].spec.replicas}')"
release "$here/teams/shop"; rm -r "$new"
