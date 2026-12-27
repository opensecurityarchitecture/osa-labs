#!/usr/bin/env bash
# The base every lab shares: three machines, network rules, identity, admission, delivery and events.
set -uo pipefail
C=$LAB_HOME/control; K=$LAB_HOME/keys; mkdir -p "$C" "$K" "$LAB_HOME"/evidence/{audit,events}; t0=$(date +%s)
# Applies files, and tries again while a service that checks them is still starting. Stops the build if they never go in.
put() { local out; for _ in $(seq 20); do out=$(kubectl "$@" 2>&1) && return 0; echo "$out" | grep -qE "AlreadyExists" && ! echo "$out" | grep -E "^Error|^error" | grep -qv "AlreadyExists" && return 0; sleep 3; done; echo "$out" | grep -iE "error|invalid|denied" | cut -c1-300; echo "stopped: kubectl $* did not go in" >&2; exit 1; }
load() { for n in $(kind get nodes --name osa); do docker save --platform linux/amd64 "$1" | docker exec -i "$n" ctr -n k8s.io images import - >/dev/null 2>&1 || echo "could not load $1 on $n"; done; }
cp "$ROOT"/base/control/*.yaml "$C/"
# The key that encrypts the cluster's database is made here and stays on this machine.
[ -f "$C/encryption.yaml" ] || cat > "$C/encryption.yaml" <<E
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: [secrets, configmaps]
    providers:
      - secretbox: {keys: [{name: lab1, secret: "$(head -c32 /dev/urandom | base64)"}]}
      - identity: {}
E
chmod 600 "$C/encryption.yaml"
# A machine that joins reads the page "cluster-info" before it has an identity. Open that page for the join, and close it afterwards.
sed -i 's#conditions: \[#conditions: [{path: /api/v1/namespaces/kube-public/configmaps/cluster-info}, #' "$C/authentication.yaml"
sed "s#LABDIR#$LAB_HOME#g" "$ROOT/base/kind.yaml" > "$LAB_HOME/kind.yaml"
kind create cluster --config "$LAB_HOME/kind.yaml" --image kindest/node:v1.36.4 --kubeconfig "$KUBECONFIG" -q || { echo "the cluster didn't start"; exit 1; }
cat "$ROOT/base/control/authentication.yaml" > "$C/authentication.yaml"
docker exec osa-control-plane sh -c 'crictl stop $(crictl ps -q --name kube-apiserver) >/dev/null'
for _ in $(seq 40); do sleep 2; kubectl get --raw /readyz >/dev/null 2>&1 && break; done
docker rm -f osa-registry osa-events >/dev/null 2>&1
docker run -d --restart=always --name osa-registry --network kind -p 127.0.0.1:5001:5000 registry:3.1.4 >/dev/null
docker run -d --restart=always --name osa-events --network kind --user "$(id -u)" -v "$LAB_HOME/evidence/events:/events" -v "$ROOT/base/collector.py:/c.py:ro" python:3.14-alpine python -u /c.py >/dev/null
for n in $(kind get nodes --name osa); do docker exec "$n" sh -c 'mkdir -p /etc/containerd/certs.d/osa-registry:5000 && printf "server = \"http://osa-registry:5000\"\n[host.\"http://osa-registry:5000\"]\n  capabilities = [\"pull\",\"resolve\"]\n" > /etc/containerd/certs.d/osa-registry:5000/hosts.toml'; done
for i in $(grep -E 'calico|kyverno|istio/|fluxcd|falco' "$ROOT/base/images.txt" | cut -d@ -f1); do load "$i" & [ "$(jobs -r | wc -l)" -ge 4 ] && wait -n; done; wait
put apply -f "$LAB_HOME/dl/calico.yaml"
kubectl label node osa-worker2 node-restriction.kubernetes.io/pool=sensitive --overwrite >/dev/null
kubectl wait --for=condition=Ready nodes --all --timeout=150s >/dev/null || { echo "the machines aren't ready"; exit 1; }
echo "cluster ready after $(( $(date +%s)-t0 )) s"
[ -f "$K/cosign.key" ] || (cd "$K" && COSIGN_PASSWORD='' cosign generate-key-pair >/dev/null 2>&1)
put apply --server-side -f "$LAB_HOME/dl/gateway-api.yaml"
put create -f "$LAB_HOME/dl/kyverno.yaml"
kubectl -n kyverno patch deploy kyverno-admission-controller --type=json -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--allowInsecureRegistry=true"}]' >/dev/null
istioctl install -y --set profile=minimal --set tag=1.32.2-distroless --set meshConfig.accessLogFile=/dev/stdout \
  --set components.cni.enabled=true --set components.cni.namespace=kube-system --set values.pilot.cni.enabled=true \
  --set values.pilot.seccompProfile.type=RuntimeDefault --set values.pilot.resources.requests.memory=256Mi --set values.global.proxy.seccompProfile.type=RuntimeDefault \
  --set values.global.proxy.resources.requests.cpu=10m --set values.global.proxy.resources.requests.memory=48Mi \
  --set values.global.proxy.resources.limits.cpu=200m --set values.global.proxy.resources.limits.memory=160Mi 2>&1 | grep -iE "error" | cut -c1-200
flux install --components=source-controller,kustomize-controller 2>&1 | grep -E "✗|error"
put apply -f "$ROOT/base/platform/35-mesh.yaml"
kubectl -n kyverno rollout status deploy --timeout=120s >/dev/null || { echo "Kyverno isn't ready"; exit 1; }
python3 - <<'P'
import os
root, home = os.environ["ROOT"], os.environ["LAB_HOME"]
pad = lambda path: "".join("            " + line for line in open(path))
text = open(f"{root}/base/platform/30-policies.yaml.tpl").read()
text = text.replace("COSIGN_PUB\n", pad(f"{home}/keys/cosign.pub")).replace("ISTIO_PUB\n", pad(f"{home}/dl/istio-key.pub"))
open(f"{home}/policies.yaml", "w").write(text)
P
put apply -f "$LAB_HOME/policies.yaml" -f "$ROOT/base/platform/50-events.yaml"
echo "platform ready after $(( $(date +%s)-t0 )) s"
