#!/usr/bin/env bash
# Starts the identity service. The key service has to be open first, because it holds the root key and the signing keys.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; export KEYS
. "$HERE/../certs.sh"; I=$LAB_HOME/identity; mkdir -p "$I"/{issuer,machine,data,answers}
DOCKER_GID=$(stat -c %g /var/run/docker.sock); export DOCKER_GID
cert "$I/issuer/issuer" identity.osa.test clientAuth DNS:identity.osa.test; cp "$C/ca.pem" "$I/issuer/ca.pem"
# Machines have an authority of their own, so that no other certificate of the lab passes for a machine.
authority "$I/machines" "machines CA"; cp "$I/machines.pem" "$I/issuer/machines.pem"
cert "$I/machine/machine" vm-1 clientAuth DNS:vm-1.osa.test "$I/machines"; cp -f "$C/identity-root.pem" "$I/machine/root.pem"
# The agent is root in its container without the right to pass over file permissions, so its key belongs to root
chmod 711 "$I/machine" "$I/answers"; chmod 644 "$I/machine/machine.pem" "$I/machine/root.pem"; sudo chown 0:0 "$I/machine/machine-key.pem"
out=$(docker compose -f "$HERE/compose.yaml" up -d --quiet-pull 2>&1) || { echo "$out" | tail -3; exit 1; }
# After a restart of this machine the key service is locked, and without it this service ends. Docker then waits up to a minute before it tries again
[ "$(docker inspect -f '{{.State.Status}}' osa-identity-issuer-1)" != restarting ] || docker restart -t 1 osa-identity-issuer-1 >/dev/null
for _ in $(seq 40); do
  docker exec osa-identity-issuer-1 /opt/spire/bin/spire-server agent list 2>/dev/null | grep "x509pop/vm-1" >/dev/null && { echo "the identity service is up, and knows this machine"; exit 0; }
  sleep 0.5
done
echo "the identity service didn't start: docker logs osa-identity-issuer-1"; exit 1
