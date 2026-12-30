#!/usr/bin/env bash
# Sets the stage for a round: one port of production is open to the internet, as the code says. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-028
got=$("$ROOT/lab" as mei pipeline set 'firewall={"from the internet": ["443"], "from the office": []}' </dev/null 2>&1)
grep -qF '"from the internet": ["443"]' <<<"$got"
