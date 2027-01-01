#!/usr/bin/env bash
# Sets the stage for a round: the key service lets the records service in, and the orders service is in the issuer's register and holds a certificate that has just been renewed.
# `stage.sh after` does the same.
set -euo pipefail
CALLS=$LAB_HOME/evidence/sp-057/calls.jsonl KEYS=$LAB_HOME/keys-service
# Whoever played the defender may have deleted the records service's way in. The lab's own setup makes it again, and does nothing while it's there. With SP-071 on top, only its two approvers can
got=$(docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$KEYS/certs:/keys/certs:ro" -v "$KEYS/people:/keys/people:ro" \
  -v "$LAB_HOME/sp-057/first:/first" -v "$ROOT/labs/SP-057/setup.py:/setup.py:ro" "$LAB_PYTHON" python /setup.py 2>&1) || { echo "the key service doesn't let the records service in: ${got:0:200}" >&2; exit 1; }
began=$(date +%s); python3 "$ROOT/services/identity/register.py" SP-057 >/dev/null
# The issuer answers a change in its register with a new certificate. The round waits until the service shows it: one that came after the event began would keep the service going
python3 -B - "$CALLS" "$began" <<'PY'
import calendar, json, sys, time
file, began = sys.argv[1], int(sys.argv[2])
for _ in range(90):
    last = next((c for c in map(json.loads, (x for x in reversed(open(file).read().splitlines()[-60:]) if x.endswith("}"))) if c["caller"].endswith("/orders")), {})
    if last.get("result") == 200 and calendar.timegm(time.strptime(last["time"], "%Y-%m-%dT%H:%M:%SZ")) + last["seconds_left"] >= began + 299:   # it lasts 300 seconds
        sys.exit()
    time.sleep(1)
sys.exit(f"the orders service has no fresh certificate, or gets no records: {last}")
PY
