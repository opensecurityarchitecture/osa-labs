#!/usr/bin/env bash
# Throws the reverse proxy away, with its key and its certificate, and builds it again from the image and the settings in this folder.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); L=${LAB_HOME:?}/sp-016; t0=$(date +%s)
docker compose -f "$HERE/compose.yaml" rm -sf front front-shipper >/dev/null 2>&1
mkdir -p "$L/old"; mv "$L/keys/front/front.pem" "$L/old/front.pem"; mv "$L/keys/front/front-key.pem" "$L/old/front-key.pem"   # kept for one check: that the application refuses it
bash "$HERE/up.sh"
echo "the reverse proxy is rebuilt in $(( $(date +%s) - t0 )) s, with a new key and a new certificate"
