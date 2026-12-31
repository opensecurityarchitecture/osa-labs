#!/usr/bin/env bash
# Sets the stage for a round: the cluster is as the platform's and the teams' files say, the breached pod of the last round is gone, the shop runs, and Kit has stolen a key that works.
set -euo pipefail
# Omar's alert comes from this lab's own rules. SP-031 brings a pipeline that loads others in their place
docker inspect osa-soc-manager-1 >/dev/null 2>&1 && ! grep -qw SP-031 "$LAB_HOME/current" || { echo "this round needs the virtual SOC with SP-059's own rules: ./lab down, and then ./lab up SP-059 --with soc" >&2; exit 1; }
# New rules start after a minute or two, and an attack before that goes unseen
python3 "$ROOT/soc/check.py" listening >&2
# Whoever played the defender may have taken a machine out of use, closed a team off with a policy, stopped the delivery, or changed what the files say
kubectl uncordon --selector kubernetes.io/os=linux >/dev/null
for f in 10-namespaces 15-people 20-team-shop 20-team-records 60-delivery; do kubectl apply -f "$ROOT/labs/SP-059/platform/$f.yaml" >/dev/null; done
for ns in team-shop team-records; do
  kubectl -n $ns get networkpolicy,authorizationpolicy -l '!kustomize.toolkit.fluxcd.io/name' -o name | { grep -vE '/(default-deny|allow-dns|allow-mesh-control)$' || true; } | while read -r one; do kubectl -n $ns delete "$one" >/dev/null; done
  kubectl -n $ns patch kustomization app --type merge -p "{\"metadata\": {\"annotations\": {\"reconcile.fluxcd.io/requestedAt\": \"$(date +%s)\"}}, \"spec\": {\"suspend\": false}}" >/dev/null   # the delivery puts the team's files back now
  for left in 'osa.lab/quarantine=true' '!app'; do kubectl -n $ns delete pod -l "$left" --ignore-not-found --grace-period=1 --timeout=60s >/dev/null; done
done
kubectl -n team-shop wait --for=create serviceaccount/orders deploy/orders --timeout=240s >/dev/null
kubectl -n team-shop wait --for=jsonpath='{.spec.replicas}'=1 deploy/orders --timeout=60s >/dev/null
# A pod that started before its account was made again never gets ready. So a second try starts a new one.
kubectl -n team-shop rollout status deploy/orders --timeout=40s >/dev/null 2>&1 || {
  kubectl -n team-shop delete pod -l app=orders --grace-period=5 >/dev/null
  kubectl -n team-shop rollout status deploy/orders --timeout=90s >/dev/null
}
for _ in $(seq 20); do got=$(IN=SP-059 "$ROOT/lab" as lea </dev/null 2>&1) || true; ! grep -qF '"records": 25' <<<"$got" || break; sleep 3; done
grep -qF '"records": 25' <<<"$got" || { echo "Lea doesn't see the 25 records in the shop: ${got:0:200}" >&2; exit 1; }
python3 "$ROOT/base/guide.py" stolen SP-059
