#!/usr/bin/env bash
# The program that puts alerts to the AI stops, and starts again.
set -euo pipefail
case ${1:-} in
  stop) docker stop -t 5 osa-sp-049-ai-service-1 >/dev/null; echo "nothing puts alerts to the AI any more" ;;
  start) docker start osa-sp-049-ai-service-1 >/dev/null; echo "the program runs again" ;;
  *) echo "event.sh stop | start" >&2; exit 2 ;;
esac
