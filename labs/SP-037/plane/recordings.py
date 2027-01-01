"""
The recording store, in the security zone. It adds to a recording and never changes one, and it has no call that deletes. Each piece carries the
checksum of the ones before it. It also reads what the systems log about sign-ins, and raises an alert for each that didn't come through the broker.
"""

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path

from common import No, keep_fresh, note, serve

STORE, ALERTS, LOGS = Path("/evidence/recordings"), "/evidence/alerts.jsonl", Path("/systems")
open_now, LOCK = {}, threading.Lock()


def append(name, what):
    if not re.fullmatch(r"[a-z0-9-]{1,80}", name):
        raise No(400, "that isn't a name for a recording")
    file = STORE / f"{name}.cast"
    with LOCK:
        if name in open_now and isinstance(what, list) and what[1] == "p":  # the broker asks each second whether the store is still there
            return {}
        if name not in open_now:
            if file.exists():
                raise No(409, "this recording is finished, and nothing can be added")
            open_now[name] = hashlib.sha256()
        chain = open_now[name]
        chain.update(json.dumps(what).encode())
        with file.open("a") as out:
            out.write(json.dumps(what) + "\n")
        with (STORE / f"{name}.sums").open("a") as out:
            out.write(chain.hexdigest() + "\n")
        if isinstance(what, list) and what[1] == "x":
            open_now.pop(name)
    return {"sum": chain.hexdigest()[:16]}


def view(person, body):
    """Security operations open a recording with a case number, and that is written down too."""
    if person != "omar" or not str(body.get("case", "")).isdigit():
        raise No(403, "security operations watch recordings, with the number of a case")
    file = STORE / f"{body['name']}.cast" if re.fullmatch(r"[a-z0-9-]{1,80}", body["name"]) else None
    if not file or not file.exists():
        raise No(404, "there is no such recording")
    note("/evidence/viewed.jsonl", who=person, recording=body["name"], case=body["case"])
    return {"lines": file.read_text().splitlines()}


def answer(call):
    if call.program == "broker" and call.path.startswith("/append/"):
        return append(call.path.removeprefix("/append/"), call.body)
    if call.person and call.path == "/watch":
        return view(call.person, call.body)
    if call.person and call.path == "/recordings":
        return {"recordings": sorted(p.stem for p in STORE.glob("*.cast"))[-20:]}
    raise No(403, "this isn't for you")


def follow():
    """Reads each system's sign-in log as it grows, and the key service's record of refusals in the access platform's own area."""
    logs = lambda: [f for f in (*LOGS.glob("*.log"), Path("/keys-log/audit.log")) if f.exists()]
    seen = {f: f.stat().st_size for f in logs()}
    while True:
        try:
            for file in logs():
                size = file.stat().st_size
                if size < seen.get(file, 0):
                    seen[file] = 0
                if size > seen.get(file, 0):
                    with file.open("rb") as log:
                        log.seek(seen.get(file, 0))
                        text = log.read()
                    text = text[:text.rfind(b"\n") + 1]  # a line that is still being written waits for the next round
                    seen[file] = seen.get(file, 0) + len(text)
                    for line in text.decode(errors="replace").splitlines():
                        guarded(look_at_keys, line) if file.name == "audit.log" else guarded(look, file.stem, line)
        except OSError as error:
            print("watch:", error, flush=True)
        time.sleep(1)


def guarded(watch, *what):
    """One line that can't be read is an alert, and the watch goes on."""
    try:
        watch(*what)
    except Exception as error:
        note(ALERTS, alert="a line in the logs can't be read", what=f"{watch.__name__}: {type(error).__name__}")


def look_at_keys(line):
    if '"path":"access/"' not in line or '"error":' not in line:
        return
    e = json.loads(line)
    # A sign-in that fails has no error of its own in this log. The refusal stands inside the answer
    if e.get("type") == "response" and (e.get("error") or "error" in ((e.get("response") or {}).get("data") or {})):
        note(ALERTS, alert="a refusal in the access platform's own area", path=e["request"].get("path"), who=(e.get("auth") or {}).get("display_name") or "nobody it knows", source=e["request"].get("remote_address"))


def look(system, line):
    if got := re.search(r"Accepted publickey for emergency from (\S+) .* ID (\S+)", line):
        note(ALERTS, alert="emergency access was used", system=system, account=got[2], source=got[1], phone="security operations on call")
    elif got := re.search(r"Accepted publickey for (\S+) from (\S+)", line):
        if got[2] != os.environ["BROKER"]:
            note(ALERTS, alert="a sign-in that didn't come through the broker", system=system, account=got[1], source=got[2])
    elif got := re.search(r"Failed publickey for (\S+) from (\S+) .*-CERT \S+ ID (.*?) \(serial", line):
        note(ALERTS, alert="a certificate for another system or tier was tried", system=system, account=got[1], certificate=got[3], source=got[2])


if __name__ == "__main__":
    STORE.mkdir(exist_ok=True)
    keep_fresh()
    threading.Thread(target=follow, daemon=True).start()
    print("the recording store is ready", flush=True)
    serve(answer, stays=True)
