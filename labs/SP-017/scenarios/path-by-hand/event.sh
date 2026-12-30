#!/usr/bin/env bash
# What somebody does at the firewall itself, past the policy manager.
#   event.sh open     a rule by hand: the first test machine's zone reaches the second one, on the port for file shares
#   event.sh knock    the path has to be closed
#   event.sh reach    an unknown machine in every zone finds what the register says
set -euo pipefail
address() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["machines"][sys.argv[2]][0])' "$LAB_HOME/network/addresses.json" "$1.osa.test"; }
knock() { docker exec osa-sp-017-test-2-1 python -B /try.py test-1 445 2>&1 || true; }
case ${1:-} in
  open)
    from=$(address test-2) to=$(address test-1); pid=$(docker inspect -f '{{.State.Pid}}' osa-firewall)
    sudo nsenter -t "$pid" -n nft insert rule inet lab managed ip saddr "${from%.*}.0/24" ip daddr "$to" tcp dport 445 accept
    got=$(knock); echo "the path is $got"; [ "$got" = open ] ;;
  knock) got=$(knock); echo "the path: $got"; [ "$got" != open ] ;;
  reach) got=$("$ROOT/lab" reach </dev/null 2>&1) || true; tail -5 <<<"$got"; grep -qF 'The network is what the register says' <<<"$got" ;;
  *) echo "event.sh open | knock | reach" >&2; exit 2 ;;
esac
