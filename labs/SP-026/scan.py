"""Reads what scan.sh found, and keeps what passes for a card number: the right length, a known first digit, the check digit, and nothing glued to either end."""

import json
import re
import sys
import types
from pathlib import Path

common = types.ModuleType("common")   # the lab's own way to know a card number, the one that guards the card log
text = (Path(__file__).parent / "plane/common.py").read_text()
exec(compile("import re\n" + text[text.index("# The first digits of the card schemes"):], "common.py", "exec"), common.__dict__)

# In the SIEM's index and in a cluster's program files, digits meet by chance, and the cluster's database numbers its slow requests with 19 digits. There only the published test cards count, the one kind that the labs pay with.
# The records in the index come from the logs, which are read in full.
BY_CHANCE = ("/indices/", "/io.containerd.snapshotter", "/io.containerd.content", "/log/pods/kube-system_etcd-")
TEST_CARDS = ("4111111111111111", "5555555555554444", "4242424242424242", "5105105105105100", "4012888888881881", "378282246310005", "371449635398431", "6011111111111117")

found = {}
for line in sys.stdin.buffer:
    place, _, piece = line.decode("latin-1").rstrip("\n").partition(":")
    for number in common.card_numbers(piece):
        if number not in TEST_CARDS and any(part in place for part in BY_CHANCE):
            continue
        where = re.sub(re.escape(sys.argv[1]) + "/", "the output of ", place)
        found.setdefault((where, number[-4:]), 0)
        found[where, number[-4:]] += 1
for (where, last4), times in sorted(found.items()):
    print(json.dumps({"where": where, "ends in": last4, "times": times}))
print(f"card numbers found in {len({w for w, _ in found})} places" if found else "no card numbers found")
sys.exit(1 if found else 0)
