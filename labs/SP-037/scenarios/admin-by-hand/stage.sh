#!/usr/bin/env bash
# Sets the stage for a round: Mei's account is open, and the server has no account of the name `helper`. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-037
"$ROOT/lab" as noor access unlock mei </dev/null >/dev/null 2>&1 || true   # it may be open already
docker exec osa-sp-037-server-1-1 deluser helper >/dev/null 2>&1 || true
! docker exec osa-sp-037-server-1-1 id helper >/dev/null 2>&1
