#!/usr/bin/env bash
# Runs kube-bench, the CIS Kubernetes Benchmark, on the control plane and on one worker.
for n in osa-control-plane osa-worker; do
  docker exec $n mkdir -p /opt/kb; docker cp -q "$LAB_HOME/kube-bench/." $n:/opt/kb/
  [ $n = osa-control-plane ] && T=master,etcd,controlplane,policies || T=node
  docker exec -w /opt/kb $n ./kube-bench run --config-dir cfg --benchmark cis-2.0 --targets $T --json 2>/dev/null > "$LAB_HOME/evidence/kube-bench-$n.json"
  python3 - "$LAB_HOME/evidence/kube-bench-$n.json" $n <<'P'
import json, sys
found = json.load(open(sys.argv[1])); total = found["Totals"]
print(f"{sys.argv[2]}: {total['total_pass']} pass, {total['total_fail']} fail, {total['total_warn']} to judge by hand")
for control in found["Controls"]:
    for group in control["tests"]:
        for r in group["results"]:
            if r["status"] == "FAIL": print("  fails", r["test_number"], r["test_desc"][:130])
P
done
