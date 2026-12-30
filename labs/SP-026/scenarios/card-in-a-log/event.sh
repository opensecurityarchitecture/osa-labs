#!/usr/bin/env bash
# What the payment program does with a debug setting on, and the scan for card numbers.
#   event.sh careless    it writes a record with a whole card number, a published test card. The card log refuses it, and the program keeps it in a file
#   event.sh scan        the scan has to find that file
#   event.sh mend        the record goes to the log with the last four digits, and the file is gone
#   event.sh clean       the scan has to find nothing
set -euo pipefail
program() { docker exec -i osa-sp-026-card-payments-1 python -B - "$1" <<'PY'
import json
import sys
from pathlib import Path
sys.path.insert(0, "/")
from common import No, program_call, stamp
LOG, FILE = "https://card-log.osa.test:8443/records", Path("/state/unsent.jsonl")
if sys.argv[1] == "careless":
    record = {"what": "a debug record", "card": "5555" * 3 + "4444", "for": "an order at " + stamp()}
    try:
        program_call(LOG, "POST", record)
        sys.exit("the card log took it")
    except No as no:
        FILE.write_text(json.dumps(record) + "\n")
        print("refused:", no.why, "The program keeps the record in a file")
elif not FILE.exists():
    print("the program keeps no such file now, so there is nothing to mend")
else:
    for record in [json.loads(line) for line in FILE.read_text().splitlines()]:
        program_call(LOG, "POST", {**record, "card": "ends in " + record["card"][-4:]})
    FILE.unlink()
    print("the record is in the log with four digits, and the file is gone")
PY
}
scan() { bash "$ROOT/labs/SP-026/scan.sh" 2>&1 || true; }
case ${1:-} in
  careless|mend) program "$1" ;;
  scan) got=$(scan); echo "$got"; grep -qF 'state/unsent.jsonl' <<<"$got" ;;
  clean) got=$(scan); echo "$got"; [ "$got" = "no card numbers found" ] ;;
  *) echo "event.sh careless | scan | mend | clean" >&2; exit 2 ;;
esac
