"""One of the company's servers: `dispatch`, `quotes` or `files`. It has a disk, and it has a memory that is gone after a restart.

The response team's controls may read both, and may put the server back to its release. They call with a certificate of their own, so this works without the company's sign-in.
"""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

from common import No, note, program_call, serve, stamp, still_connected

NAME, DISK, CLEAN = os.environ["NAME"], Path("/disk"), Path("/clean")
memory = {"server": NAME, "started": stamp(), "calls": [], "found in memory": []}
sent = []


def programs(where=DISK):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((where / "programs").iterdir()) if p.is_file()}


def fresh():
    """The disk as it was released. The program itself is in the image, and can't change."""
    for old in DISK.iterdir():
        shutil.rmtree(old) if old.is_dir() else old.unlink()
    for new in CLEAN.iterdir():
        shutil.copytree(new, DISK / new.name)
    if programs() != json.loads((CLEAN / "settings/released.json").read_text()):
        raise No(500, "the release doesn't match its list of hashes")


def month_end():
    """At the end of a month `dispatch` copies its deliveries to `files`. A copy that begins late looks like data that leaves."""
    while True:
        busy = Path("/run-state/month-end").exists()
        if busy:
            try:
                word = {"who": NAME, "password": Path("/secret").read_text().strip()}   # a program signs in with a key of its own
                told = {"Authorization": program_call("https://company-signin.osa.test:8443/pass", "POST", word, pair=None)["pass"]}
                program_call("https://files.osa.test:8443/copies", "POST", {"text": "x" * 200000}, told, pair=None)
                sent.append((time.time(), 200000))
            except (No, OSError) as no:
                print("the copy failed:", no, flush=True)
        for trace in Path("/run-state").glob("in-memory-*"):   # what an intruder's program would leave in the memory alone
            memory["found in memory"].append(trace.read_text().strip())
            trace.unlink()
        time.sleep(1 if busy else 0.5)


def who(call):
    """Everybody else shows a pass of the company, and the server asks the company's sign-in about it."""
    if not call.token:
        raise No(401, "a pass of the company is needed")
    return program_call("https://company-signin.osa.test:8443/check", headers={"Authorization": call.token}, pair=None)


def answer(call):
    memory["calls"] = [*memory["calls"][-40:], f"{stamp()} {call.address} {call.method} {call.path}"]
    if call.path not in ("/health", "/copies"):
        (DISK / "log").mkdir(exist_ok=True)
        with (DISK / "log/calls.log").open("a") as log:
            log.write(f"{stamp()} {call.address} {call.method} {call.path}\n")
    what, ours = (call.method, call.path), call.issuer == "response CA" and call.person == "containment.osa.test"
    if what == ("GET", "/health"):
        return {"name": NAME, "started": memory["started"], "programs": programs(), "sent in a minute": sum(n for at, n in sent if at > time.time() - 60), "sends to": "files, the month's deliveries" if sent and sent[-1][0] > time.time() - 5 else ""}
    if what == ("GET", "/price") and NAME == "quotes":
        return {"price": "12.40", "for": "a parcel to Zurich"}
    if what == ("POST", "/memory") and ours:
        return {"at": stamp(), "data": base64.b64encode(json.dumps({**memory, "programs": programs()}, indent=1).encode()).decode()}
    if what == ("POST", "/image") and ours:
        file = Path("/tmp/disk.img")
        file.unlink(missing_ok=True)
        got = subprocess.run(["mke2fs", "-q", "-t", "ext4", "-O", "^has_journal", "-b", "1024", "-d", str(DISK), str(file), "2048"], capture_output=True, text=True)
        if got.returncode:
            raise No(500, got.stderr.strip()[:200])
        return {"at": stamp(), "data": base64.b64encode(file.read_bytes()).decode()}
    if what == ("POST", "/rebuild") and ours:
        fresh()
        threading.Timer(0.5, lambda: os._exit(0)).start()   # Docker starts it again
        return {"server": NAME, "programs": programs(), "rebuilt": stamp()}
    says = who(call)
    if what == ("POST", "/copies") and NAME == "files" and says["who"] == "dispatch":
        return {"taken": len(call.body["text"])}
    if what == ("POST", "/restart") and says["role"] == "administrator":
        note("/evidence/restarts.jsonl", server=NAME, by=says["who"], why=call.body["why"])
        with (DISK / "log/system.log").open("a") as log:
            log.write(f"{stamp()} restarted by {says['who']}: {call.body['why']}\n")
        threading.Timer(0.5, lambda: os._exit(0)).start()
        return {"server": NAME, "restarts": stamp()}
    if what == ("GET", "/work"):
        return {"dispatch": {"sent out": "four parcels", "by": says["who"]}, "files": {"open": "the holiday list", "by": says["who"]}}.get(NAME, {"by": says["who"]})
    raise No(403, "that isn't for you")


if not (DISK / "settings/released.json").exists():
    fresh()
threading.Thread(target=month_end, daemon=True).start()
threading.Thread(target=still_connected, daemon=True).start()
print(f"{NAME} is ready", flush=True)
serve(answer, callers="/lab/trust.pem", known=None)
