#!/usr/bin/env bash
# What happens to the resolver, the one server in the DMZ that may ask the outside for a name.
#   event.sh stop     the server goes down, as after a bad update. The program that ships its records goes with it
#   event.sh start    the server starts again, with both programs
set -euo pipefail
case ${1:-} in
  stop) docker stop -t 3 osa-sp-016-resolver-shipper-1 osa-sp-016-resolver-1 >/dev/null; echo "the resolver is down, so nobody inside finds a new outside name" ;;
  start) docker start osa-sp-016-resolver-1 >/dev/null; docker start osa-sp-016-resolver-shipper-1 >/dev/null; echo "the resolver runs again" ;;
  *) echo "event.sh stop | start" >&2; exit 2 ;;
esac
