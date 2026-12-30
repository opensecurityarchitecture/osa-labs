#!/usr/bin/env bash
# What happens to the backup server, and a look at the rebuilt sign-in service.
#   event.sh delete      every copy leaves the backup server. The lab keeps them aside, and stage.sh brings them back
#   event.sh signs-in    the sign-in service in the clean room answers
set -euo pipefail
B=$LAB_HOME/sp-056/data/backup
case ${1:-} in
  delete)
    mkdir -p "$B/snapshots-away"; find "$B/repository/snapshots" -type f -exec mv -t "$B/snapshots-away" {} +
    echo "$(find "$B/snapshots-away" -type f | wc -l) copies are gone from the backup server" ;;
  signs-in)
    docker run --rm -i --network osa-clean -u "$(id -u):$(id -g)" -v "$LAB_HOME/sp-056/room-hosts:/etc/hosts:ro" -v "$LAB_HOME/sp-056/lab:/lab:ro" osa-recovery:lab python -B - <<'PY'
import json, ssl, sys, urllib.request
try:
    about = json.load(urllib.request.urlopen("https://login.osa.test:8443/realms/lab/.well-known/openid-configuration", context=ssl.create_default_context(cafile="/lab/ca.pem"), timeout=10))
except OSError as error:
    sys.exit(f"no sign-in service answers in the clean room: {error}")
print("the sign-in service answers in the clean room:", about["issuer"])
PY
    ;;
  *) echo "event.sh delete | signs-in" >&2; exit 2 ;;
esac
