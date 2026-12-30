#!/usr/bin/env bash
# What no person here does.
#   event.sh attacked    the feeds put the flaw on the list of those under attack
set -euo pipefail
[ "${1:-}" = attacked ] || { echo "event.sh attacked" >&2; exit 2; }
echo '["LAB-2026-0101"]' > "$LAB_HOME/sp-038/news/attacked.json"; echo "the feeds say that LAB-2026-0101 is under attack"
