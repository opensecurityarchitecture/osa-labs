"""Counts what each source sends. A source that goes quiet makes a record of its own, and so does an archive that changed.

Every record gets the time it arrived beside its own, and goes into one file, which the detection engine reads.
"""

import hashlib
import json
import os
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, serve, stamp
from monitoring import more
from bucket import Archive

EVENTS, DIGESTS, SILENT = Path("/evidence/events.jsonl"), Path("/evidence/digests.json"), int(os.environ["SILENT_AFTER"])
INVENTORY = json.loads(Path("/inventory.json").read_text())
PLATFORM = {"isolation", "console", "automation", "platform-watch", "rules-pipeline"}
seen, counts, quiet, writing = {name: time.time() for name in INVENTORY}, {}, set(), threading.Lock()


def write(records):
    with writing, open(EVENTS, "a") as file:
        for r in records:
            file.write(json.dumps({**r, "arrived": stamp()}) + "\n")


def answer(call):
    if (call.method, call.path) != ("POST", "/records") or not (call.person == "collector" or call.program in PLATFORM | more()):
        raise No(403, "only the collector and the platform's own programs write here")
    for r in call.body:
        if call.person == "collector" and r.get("host") in INVENTORY:   # what the platform says about a machine doesn't count as the machine speaking
            seen[r["host"]], counts[r["host"]] = time.time(), counts.get(r["host"], 0) + 1
            quiet.discard(r["host"])
    write(call.body)
    return {"written": len(call.body)}


def listen_for_silence():
    while time.sleep(2) or True:
        keep(Path("/evidence/sources.json"), {name: {"records": counts.get(name, 0), "last": stamp(seen[name]), "quiet": name in quiet, "owner": about["owner"]} for name, about in INVENTORY.items()})
        for name, about in INVENTORY.items():
            if time.time() - seen[name] > SILENT and name not in quiet:
                quiet.add(name)
                write([{"time": stamp(), "host": name, "program": "arrivals", "event": "source-silent", "message": f"no record from {name} for {SILENT} seconds. Its owner is {about['owner']}"}])


def compare_archive():
    """The daily digest, each half minute here: what was kept is still what it was."""
    archive = Archive(os.environ["READER"], os.environ["READER_KEY"])
    known = json.loads(DIGESTS.read_text()) if DIGESTS.exists() else {}
    while True:
        try:
            for name in archive.names():
                code, data, _ = archive.call("GET", f"/logs/{name}")
                digest = hashlib.sha256(data).hexdigest()
                if code == 200 and known.setdefault(name, digest) != digest:
                    write([{"time": stamp(), "host": "archive", "program": "arrivals", "event": "archive-changed", "message": f"{name} is no longer what it was"}])
                    known[name] = digest
            keep(DIGESTS, known)
        except OSError as error:
            print("error:", error, flush=True)
        time.sleep(30)


keep_fresh()
for job in (listen_for_silence, compare_archive):
    threading.Thread(target=job, daemon=True).start()
print("arrivals is ready", flush=True)
serve(answer, largest=20_000_000)   # after a break the collector sends a few megabytes at once
