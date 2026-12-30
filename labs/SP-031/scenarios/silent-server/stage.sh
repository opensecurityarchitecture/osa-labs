#!/usr/bin/env bash
# Sets the stage for a round: the billing server sends its records. `stage.sh after` does the same.
set -euo pipefail
docker start osa-sp-031-billing-log-1 >/dev/null
heard() { python3 -c 'import json, sys; sys.exit(json.load(open(sys.argv[1]))["billing"]["quiet"])' "$LAB_HOME/evidence/sp-031/sources.json"; }
for _ in $(seq 60); do sleep 3; ! heard || exit 0; done   # three seconds first, since the list may be from before the start
echo "the billing server is still silent" >&2; exit 1
