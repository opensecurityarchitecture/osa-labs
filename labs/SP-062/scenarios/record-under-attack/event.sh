#!/usr/bin/env bash
# What only the lab can do in this event.
#   all-there      each line about Sam on the list has its record in the store
#   take-account   Mei takes Sam's account out of the store, with the keeper's key from the safe
#   give-account   the account is back, for the next round
set -euo pipefail
L=$LAB_HOME/sp-062; C=osa-sp-062-records-1
admin() { docker exec -i "$C" sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 "$@" 2>&1' sh "$@"; }
accounts() { admin list-users | awk 'NR > 2 { print $1 }'; }
case ${1:-} in
  all-there)
    docker run --rm -i --network osa-security -u "$LAB_UID:$LAB_GID" --cap-drop ALL -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/store/reader.key:/reader.key:ro" -v "$LAB_HOME/evidence/sp-062:/seen:ro" osa-datacare:lab python -B - <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "/")
from bucket import Archive
store = Archive("reader", Path("/reader.key").read_text().strip())
kept = [json.loads(store.call("GET", f"/activity/{name}")[1]) for name in store.names(prefix="sam/")[-50:]]
listed = [r for f in ("data/data.jsonl", "routes/routes.jsonl") for r in map(json.loads, Path("/seen", f).read_text().splitlines()) if r["who"] == "sam"]
missing = [r for r in listed if not any(k["act"] == r["act"] and k.get("why") == r.get("why") and abs(int(k["time"][17:19]) - int(r["time"][17:19])) in (0, 1, 59) for k in kept)]
print(f"{len(listed)} on the list, {len(missing)} missing in the store")
sys.exit(bool(missing) or not listed)
PY
    ;;
  take-account) admin delete-user --access sam; ! accounts | grep -x sam ;;
  give-account)
    if ! accounts | grep -x sam > /dev/null; then admin create-user --access sam --secret "$(cat "$L/store/sam.key")" --role admin; fi
    accounts | grep -x sam ;;
  *) echo "event.sh all-there | take-account | give-account" >&2; exit 2 ;;
esac
