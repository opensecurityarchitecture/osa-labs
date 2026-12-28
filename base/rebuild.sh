#!/usr/bin/env bash
# Deletes the cluster and its keys, builds both again from code, and tries the old credentials on the new cluster.
names() { kubectl get deploy,sts,networkpolicy,role,rolebinding -A -o name | sort | sha1sum; }
mapfile -t P < "$LAB_HOME/current"; OLD=$(kubectl -n kube-system create token default --duration=1h); ADMIN=$(mktemp); cp "$KUBECONFIG" "$ADMIN"; before=$(names); t0=$(date +%s)
KEEP_SOC=1 "$ROOT/lab" down >/dev/null; "$ROOT/lab" up "${P[@]}" || exit 1
took=$(( $(date +%s)-t0 )); same=$([ "$before" = "$(names)" ] && echo yes || echo no)
token=$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $OLD" https://127.0.0.1:6443/apis)
admin=$(KUBECONFIG=$ADMIN kubectl --insecure-skip-tls-verify=true get nodes 2>&1 | tail -1 | cut -c1-120); rm -f "$ADMIN"
printf 'rebuilt in %s s\nsame workloads and rules as before: %s\nold service token: %s (401 is a refusal)\nold administrator certificate: %s\n' "$took" "$same" "$token" "$admin"
python3 - "$took" "$same" "$token" "$admin" <<'P'
import json, os, sys
took, same, token, admin = sys.argv[1:]
json.dump({"seconds": int(took), "same": same == "yes", "token": token, "admin": admin}, open(os.environ["LAB_HOME"] + "/evidence/rebuild.json", "w"))
P
