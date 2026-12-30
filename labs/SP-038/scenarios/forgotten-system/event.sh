#!/usr/bin/env bash
# What no person does at a desk of this lab.
#   event.sh start    somebody starts a server for a project
#   event.sh stop     its owner has it switched off
#   event.sh gone     does it still answer?
set -euo pipefail
N=osa-sp-038-new-1-1
case ${1:-} in
  start) docker start "$N" >/dev/null; echo "a server answers at new-1.osa.test, and nobody was told" ;;
  stop) docker stop -t 1 "$N" >/dev/null; echo "new-1 is off" ;;
  gone) [ "$(docker inspect -f '{{.State.Running}}' "$N")" = false ]; echo "new-1 answers no more" ;;
  *) echo "event.sh start|stop|gone" >&2; exit 2 ;;
esac
