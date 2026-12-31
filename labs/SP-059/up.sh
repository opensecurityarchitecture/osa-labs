#!/usr/bin/env bash
# What SP-059 adds to the base: two made-up teams, the entrance, and signed images delivered from the registry.
set -uo pipefail
K=$LAB_HOME/keys; t0=$(date +%s); export COSIGN_PASSWORD=''
# Applies files, and tries again while a service that checks them is still starting. Stops the build if they never go in.
put() { local out; for _ in $(seq 20); do out=$(kubectl "$@" 2>&1) && return 0; echo "$out" | grep -E "AlreadyExists" >/dev/null && ! echo "$out" | grep -E "^Error|^error" | grep -v "AlreadyExists" >/dev/null && return 0; sleep 3; done; echo "$out" | grep -iE "error|invalid|denied" | cut -c1-300; echo "stopped: kubectl $* did not go in" >&2; exit 1; }
push() { docker push -q --platform linux/amd64 "$REG/$1" >/dev/null 2>&1 || docker push -q "$REG/$1" >/dev/null || echo "could not push $1"; }
sign() { d=$(curl -sI -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json' "http://$REG/v2/${1%%:*}/manifests/${1##*:}" | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:"{print $2}')
  cosign sign -y --recursive --key "$K/cosign.key" --use-signing-config=false --new-bundle-format=false --tlog-upload=false --allow-http-registry "$REG/${1%%:*}@$d" >/dev/null 2>&1 || echo "could not sign $1"; }
docker build -q -t "$REG/lab/app:1.0" "$LAB/app" >/dev/null 2>&1 || { echo "the demo service didn't build"; exit 1; }
docker tag postgres:18-alpine "$REG/lab/postgres:18"; docker tag nginx:stable-alpine "$REG/lab/unsigned:1.0"; docker tag "$REG/lab/app:1.0" "$REG/istio/proxyv2:ours"
for i in lab/app:1.0 lab/postgres:18 lab/unsigned:1.0 istio/proxyv2:ours; do push $i; done
for i in lab/app:1.0 lab/postgres:18 istio/proxyv2:ours; do sign $i; done   # the tests try to run two of them: one that nobody signed, and one under Istio's name that only we signed
for f in 10-namespaces 15-people 20-team-shop 20-team-records; do put apply -f "$LAB/platform/$f.yaml"; done
openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj "/CN=*.osa.test" -addext "subjectAltName=DNS:*.osa.test" -keyout "$K/entrance.key" -out "$K/entrance.crt" 2>/dev/null
kubectl -n ingress create secret tls entrance-cert --cert="$K/entrance.crt" --key="$K/entrance.key" >/dev/null
kubectl -n team-records create secret generic db-password --from-literal=password="$(openssl rand -hex 16)" >/dev/null
put apply -f "$LAB/platform/40-entrance.yaml"
put -n ingress patch service entrance-istio -p '{"spec":{"ports":[{"port":443,"nodePort":30443}]}}'   # the port that the lab network opens to the outside
for t in shop records; do flux push artifact "oci://$REG/deploy/$t:latest" --path "$LAB/teams/$t" --source osa-labs --revision "lab@sha1:$(cat "$LAB/teams/$t"/* | sha1sum | cut -d' ' -f1)" --insecure-registry 2>&1 | grep -E "✗|error"; done
put apply -f "$LAB/platform/60-delivery.yaml"
for ns in ingress team-shop team-records; do for _ in $(seq 60); do kubectl -n $ns get deploy -o name 2>/dev/null | grep . >/dev/null && break; sleep 2; done; kubectl -n $ns wait --for=condition=Available deploy --all --timeout=120s >/dev/null || { echo "$ns isn't ready"; exit 1; }; done
kubectl -n team-records wait --for=condition=Ready pod/db-0 --timeout=90s >/dev/null || { echo "the database isn't ready"; exit 1; }
echo "SP-059 ready after $(( $(date +%s)-t0 )) s more."
