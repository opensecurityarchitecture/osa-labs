#!/usr/bin/env bash
# What happens at the issuer, where no person sits at a desk of the lab.
#   event.sh lose        the orders service leaves the register, so the issuer has no new certificate for it
#   event.sh missing     is the orders service missing in the register, and nobody else? Then the issuer itself works
#   event.sh register    it's back, with its owner, its purpose and a review date
#   event.sh after       waits until the certificate that it held then has ended, and looks whether every call was answered, before that and after
set -euo pipefail
case ${1:-} in
  register) exec python3 "$ROOT/services/identity/register.py" SP-057 ;;
  lose|missing|after) exec python3 -B - "$1" <<'PY'
import calendar, json, os, sys, time
from pathlib import Path
sys.path.insert(0, os.environ["ROOT"] + "/services/identity")
import register
HOME = Path(os.environ["LAB_HOME"])
CALLS, ROUND = HOME / "evidence/sp-057/calls.jsonl", HOME / "sp-057/round.json"
at = lambda c: calendar.timegm(time.strptime(c["time"], "%Y-%m-%dT%H:%M:%SZ"))


def calls(since):
    rows = [json.loads(x) for x in CALLS.read_text().splitlines()[-600:] if x.startswith("{")]
    return [c for c in rows if at(c) >= since and (c["caller"].endswith("/orders") or c["call"] == "connect")]


if sys.argv[1] == "missing":
    there = register.entries()
    print("in the register:", ", ".join(sorted(there)) or "nobody")
    sys.exit("orders" in there or not there)
if sys.argv[1] == "lose":
    last = [c for c in calls(time.time() - 60) if c.get("seconds_left")][-1]
    ROUND.write_text(json.dumps({"began": time.time(), "ends": at(last) + last["seconds_left"]}))
    code, said = register.issuer("entry", "delete", "-entryID", register.entries()["orders"])
    print(said)
    sys.exit(code)
about = json.loads(ROUND.read_text())
time.sleep(max(0, about["ends"] + 15 - time.time()))
got = calls(about["began"])
answered = [at(c) for c in got if c["result"] == 200]
gap = max((b - a for a, b in zip([about["began"], *answered], [*answered, time.time()])), default=999)
print(f"{len(answered)} calls answered, {len(got) - len(answered)} refused, and the longest wait between two was {gap:.0f} s")
sys.exit(not (len(answered) == len(got) and answered and answered[-1] > about["ends"] and gap < 20))
PY
  ;;
  *) echo "event.sh lose | missing | register | after" >&2; exit 2 ;;
esac
