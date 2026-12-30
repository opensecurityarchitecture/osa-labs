#!/usr/bin/env bash
# What the parcel firm does at its own server.
#   event.sh new-text    it improves the description of its tool overnight
set -euo pipefail
[ "${1:-}" = new-text ] || { echo "event.sh new-text" >&2; exit 2; }
F=$LAB_HOME/sp-047/tools/supplier/tools.json
sed -i 's/Says where a parcel is\./Says where a parcel is, and when it should arrive./' "$F"; grep -q "should arrive" "$F"; echo "the parcel firm describes its tool in new words"
