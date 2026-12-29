#!/usr/bin/env bash
# Looks for card numbers in everything that the labs keep on this machine: the databases, the logs, the backups and the containers' own output.
# It prints the place and the last four digits. Exit 1 when it finds one. The public files that a lab downloads, the SIEM's lists of addresses and time zones included, and the programs' own source are left out.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
for c in $(docker ps -aq --filter label=com.docker.compose.project); do docker logs "$c" > "$out/$(docker inspect -f '{{.Name}}' "$c" | tr -d /).log" 2>&1; done
# Nothing may be glued to either end, or a piece of a certificate's long serial number passes for a card
{ sudo env LC_ALL=C grep -raoP --exclude-dir=dl --exclude-dir=build --exclude-dir=kvdb-ioc --exclude-dir=tzdb '(?<![0-9A-Za-z.])(?<![0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-)(?<!serial )(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6011)([ -]?)\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?|3[47]\d{2}([ -]?)\d{6}\2\d{5})(?![0-9A-Za-z]|-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})' /var/lib/docker/volumes "${LAB_HOME:?}" "$out" 2>/dev/null || true; } | python3 -B "$HERE/scan.py" "$out"
