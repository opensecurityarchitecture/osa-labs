#!/usr/bin/env bash
# Signs in as one of the people of a lab with a cluster, from the zone where that person works. The desk is a container with kubectl and that person's account.
# With a command it runs kubectl with it, and without one it opens a shell.
set -euo pipefail
LAB=$1 WHO=$2; shift 2
read -ra AT <<<"${DESK_OPTIONS:-}"
AT=(docker run --rm -i --init --dns 127.0.0.1 "${AT[@]}" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -w /tmp -v "$LAB_HOME/network/hosts:/etc/hosts:ro"); [ ! -t 0 ] || AT+=(-t)
if [ "$WHO" = lea ]; then   # a customer has a browser and no account here
  [ $# -gt 0 ] || set -- curl -sS -m 8 --cacert /entrance.pem https://shop.osa.test:30443/
  exec "${AT[@]}" --network osa-outside -v "$LAB_HOME/keys/entrance.crt:/entrance.pem:ro" --entrypoint "" "$LAB_NGINX" "$@"
fi
FILE=$LAB_HOME/people/$WHO.kubeconfig
[ -f "$FILE" ] || { echo "$WHO has no desk in this lab" >&2; exit 1; }
case $WHO in mei) ZONE=osa-admin ;; omar) ZONE=osa-security ;; *) ZONE=osa-users ;; esac
if [ $# -eq 0 ]; then python3 "$ROOT/base/banner.py" "$(basename "$LAB")" "$WHO"; echo "  Try: kubectl get pods" >&2; set -- sh; elif [ "$1" != sh ] && [ "$1" != kubectl ]; then set -- kubectl "$@"; fi
exec "${AT[@]}" --network "$ZONE" -e KUBECONFIG=/me -e "PS1=$WHO@osa:\w\$ " -v "$FILE:/me:ro" -v "$LAB_HOME/bin/kubectl:/usr/local/bin/kubectl:ro" --entrypoint "" "$LAB_NGINX" "$@"
