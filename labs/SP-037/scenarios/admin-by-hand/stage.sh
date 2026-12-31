#!/usr/bin/env bash
# Sets the stage for a round: Mei's account is open, and the server has its own two administrators and no account of the name `helper`. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-037
"$ROOT/lab" as noor access unlock mei </dev/null >/dev/null 2>&1 || true   # it may be open already
docker exec osa-sp-037-server-1-1 sh -c 'deluser helper; delgroup helper; sed -i "s/^\(wheel:[^:]*:[^:]*:\).*/\1admin,emergency/" /etc/group; ! id helper' >/dev/null 2>&1 || { echo "server-1 still has the account helper, or doesn't run" >&2; exit 1; }
