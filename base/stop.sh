#!/bin/sh
# Stops every container of the lab at once, and asks nothing. Nothing is deleted, and ./lab up starts the same containers again.
# It stands by itself, so that it also works when the rest of the lab's files are gone: the lab's time limit runs a copy of it.
AT=${LAB_HOME:-$HOME/.osa-labs}; WHY=${1:-somebody stopped it}
ours() { docker ps --format '{{.ID}}|{{.Names}}|{{.Networks}}|{{.Labels}}' | awk -F'|' '$2 ~ /^osa-/ || $3 ~ /(^|,)(osa|osa-[^,]*|kind)(,|$)/ || $4 ~ /(^|,)osa\.lab\// {print $1}'; }
mkdir -p "$AT"; echo "$WHY, $(date '+%d %B %H:%M')" > "$AT/stopped"   # before the first container stops. From here on no desk opens and no round starts
n=0
while [ $n -lt 5 ]; do   # more than once, because a program may start another container while the first ones stop
  now=$(ours) || { echo "Docker doesn't answer. Switch this machine off" >&2; exit 1; }
  [ -n "$now" ] || { echo "everything in the lab is stopped"; exit 0; }
  echo "$now" >> "$AT/stopped.ids"
  # shellcheck disable=SC2086
  docker kill $now >/dev/null 2>&1
  n=$((n + 1))
done
[ -z "$(ours)" ] || { echo "something in the lab still runs. Switch this machine off" >&2; exit 1; }
echo "everything in the lab is stopped"
