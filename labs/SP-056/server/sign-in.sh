#!/bin/bash
# The sign-in service in the clean room. An account for the pipeline is made while the service is still off, and the pipeline deletes it at the end.
set -eu
until [ -f /server/go ]; do sleep 1; done
run=$(cat /server/go)
if [ "$run" != "$(cat /tmp/first-done 2>/dev/null || true)" ]; then
  FIRST=$(cat /server/conf/first); export FIRST
  /opt/keycloak/bin/kc.sh bootstrap-admin service --client-id recovery --client-secret:env FIRST; unset FIRST
  echo "$run" > /tmp/first-done
fi
me=$$; (while [ "$(cat /server/go 2>/dev/null)" = "$run" ]; do sleep 1; done; kill -TERM $me) &
exec /opt/keycloak/bin/kc.sh start
