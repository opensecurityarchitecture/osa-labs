#!/usr/bin/env bash
# What no person does at a desk of this lab.
#   event.sh start     Ravi's helper starts on a server, with Ravi's own key
#   event.sh stop      Ravi switches it off
#   event.sh gone      is the helper off, and does the old key still open anything?
set -euo pipefail
N=osa-sp-047-helper-1
case ${1:-} in
  start) docker start "$N" >/dev/null; echo "a helper counts the open tickets, and nobody was told" ;;
  stop) docker stop -t 1 "$N" >/dev/null; echo "the helper is off" ;;
  gone) [ "$(docker inspect -f '{{.State.Running}}' "$N")" = false ] || { echo "the helper still runs"; exit 1; }
    python3 - "$LAB_HOME/sp-047/state/tickets/data.json" <<'PY'
import json, pathlib, sys
file = pathlib.Path(sys.argv[1])
good = not file.exists() or json.loads(file.read_text())["keys"]["ravi"]["key"]
print("the helper is off, and the old key is still good" if good else "the helper is off, and the old key opens nothing")
sys.exit(bool(good))
PY
  ;;
  *) echo "event.sh start|stop|gone" >&2; exit 2 ;;
esac
