#!/usr/bin/env bash
# What only the picture store can say.
#   event.sh kept       has the store kept a file that isn't a picture?
#   event.sh arrived    has a picture arrived since the round began?
set -euo pipefail
case ${1:-} in
  kept) ;;
  arrived) new=$(find "$LAB_HOME/sp-008/pictures" -type f -newer "$LAB_HOME/sp-008/round-begins" | wc -l); echo "$new new pictures in the store"; [ "$new" -gt 0 ]; exit ;;
  *) echo "event.sh kept | arrived" >&2; exit 2 ;;
esac
exec python3 - "$LAB_HOME/sp-008/pictures" <<'PY'
import sys
from pathlib import Path
files = [f for f in Path(sys.argv[1]).iterdir() if f.is_file()]
odd = [f.name for f in files if f.read_bytes()[:4] not in (b"\x89PNG", b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe1", b"\xff\xd8\xff\xdb")]
print(f"{len(files)} files in the store, and {len(odd)} of them no picture")
sys.exit(bool(odd))
PY
