#!/usr/bin/env bash
# What happens at North, where no person sits at a desk of the lab.
#   event.sh front-desk    a program inside North books again and again for 40 seconds, at North's own copy of the service, and prints each number it was given
#   event.sh count         each of those numbers is among the bookings once
set -euo pipefail
L=$LAB_HOME/sp-074
sql() { docker exec -i "osa-sp-074-db-$1-1" psql -h /tmp -U postgres -At -v ON_ERROR_STOP=1 bookings; }
case ${1:-} in
  front-desk)
    docker rm -f osa-front-desk >/dev/null 2>&1 || true
    docker run -d --name osa-front-desk --dns 127.0.0.1 --label osa.lab/desk=front --network osa-north -u "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/keys/site-code:/keys:ro" \
      -v "$(cd "$(dirname "$0")" && pwd)/front_desk.py:/front_desk.py:ro" -e "PROBE=$(cat "$L/codes/probe")" osa-booking:lab python -Bu /front_desk.py >/dev/null
    for _ in $(seq 20); do if grep -q '^booked' <<<"$(docker logs osa-front-desk 2>&1)"; then echo "the front desk has its first booking"; exit 0; fi; sleep 1; done
    docker logs osa-front-desk 2>&1 | tail -3; exit 1 ;;
  count)
    numbers=$(docker logs osa-front-desk 2>/dev/null | awk '$1 == "booked" {print $2}')
    [ -n "$numbers" ] || { echo "the front desk has no bookings"; exit 1; }
    lead=; for n in north-a north-b south; do [ "$(sql "$n" <<<'select pg_is_in_recovery()' 2>/dev/null)" != f ] || lead=$n; done
    [ -n "$lead" ] || { echo "no database takes writes"; exit 1; }
    given=$(wc -l <<<"$numbers")
    once=$(sql "$lead" <<<"select count(*) from (select ref from bookings where ref in ($(sed "s/.*/'&'/" <<<"$numbers" | paste -sd,)) group by ref having count(*) = 1) x")
    echo "the front desk was given $given numbers, and $once of them are there once"
    [ "$given" = "$once" ] ;;
  *) echo "event.sh front-desk | count" >&2; exit 2 ;;
esac
