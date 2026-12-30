#!/usr/bin/env bash
# What no person does at a desk of this lab.
#   event.sh odd      a program turns up on `quotes` that nobody released. It's one line of harmless text
set -euo pipefail
[ "${1:-}" = odd ] || { echo "event.sh odd" >&2; exit 2; }
echo "a harmless line that stands in for a stranger's program" > "$LAB_HOME/sp-036/disks/quotes/programs/helper"
echo "helper was started from 203.0.113.66, with the account of quotes" > "$LAB_HOME/sp-036/run/quotes/in-memory-1"
sleep 1   # the server reads its memory's part twice a second
echo "quotes has a program that nobody released, and its memory says where it came from"
