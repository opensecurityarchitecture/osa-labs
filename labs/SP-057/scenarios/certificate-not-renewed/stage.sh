#!/usr/bin/env bash
# Sets the stage for a round: the key service lets the records service in, and the orders service is in the issuer's register and holds a certificate that has just been renewed.
# `stage.sh after` does the same.
set -euo pipefail
CALLS=$LAB_HOME/evidence/sp-057/calls.jsonl KEYS=$LAB_HOME/keys-service
# Whoever played the defender may have deleted the records service's way in. The lab's own setup makes it again, and does nothing while it's there. With SP-071 on top, only its two approvers can
got=$(docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$KEYS/certs:/keys/certs:ro" -v "$KEYS/people:/keys/people:ro" \
  -v "$LAB_HOME/sp-057/first:/first" -v "$ROOT/labs/SP-057/setup.py:/setup.py:ro" "$LAB_PYTHON" python /setup.py 2>&1) || { echo "the key service doesn't let the records service in: ${got:0:200}" >&2; exit 1; }
python3 "$ROOT/services/identity/register.py" SP-057 >/dev/null
renewed() { grep -F 'spiffe://osa.test/orders' "$CALLS" | tail -1 | grep -E '"result": 200, "seconds_left": (1[2-9][0-9]|[23][0-9][0-9])' >/dev/null; }
for _ in $(seq 90); do ! renewed || exit 0; sleep 1; done
echo "the orders service has no fresh certificate, or gets no records: $(grep -F 'spiffe://osa.test/orders' "$CALLS" | tail -1)" >&2; exit 1
