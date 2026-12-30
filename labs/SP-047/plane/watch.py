"""Watches the agents. Every two seconds it reads the gateway's record and looks for three things: many records at once, refusal after refusal, and a yes that came within three seconds.

Once a week, which lasts a minute here, it looks for agents that nobody registered: personal keys that a program uses, and products that somebody has let into their mail.
"""

import json
import sys
import threading
import time
from pathlib import Path

from common import No, note, program_call, still_connected

CALLS, WEEK, MANY, FAST = Path("/evidence/calls.jsonl"), 60, 200, 3
told = set()


def alert(key, text, to="omar", **what):
    if key not in told:
        told.add(key)
        note("/evidence/alerts.jsonl", alert=text, to=to, **what)


def look(begun):
    rows = [r for r in map(json.loads, CALLS.read_text().splitlines()) if r["time"] >= begun] if CALLS.exists() else []
    sessions = {}
    for r in rows:
        sessions.setdefault(r["session"], []).append(r)
        if r.get("seconds") is not None and r["seconds"] < FAST and r["decision"] == "a person said yes":
            alert(("fast", r["session"], r["request"]), "a yes came within three seconds", approver=r["approver"], agent=r["agent"], person=r["person"], tool=r["tool"], request=r["request"], seconds=r["seconds"])
    for n, own in sessions.items():
        about = {"session": n, "agent": own[0]["agent"], "person": own[0]["person"]}
        if (many := sum(r.get("records", 0) for r in own)) > MANY:
            alert(("many", n), "an agent reads far more records than usual", records=many, **about)
        if (no := sum(r["decision"] in ("refuse", "the tool refused") for r in own)) >= 4:
            alert(("refused", n), "an agent is refused again and again", refusals=no, **about)


def search():
    """What works for us that isn't in the registry? A key in a program and a product in a mailbox are the two usual ways in."""
    for owner, k in program_call("https://tickets.osa.test:8443/keys").items():
        if k["calls in the last minute"] >= 5:
            alert(("key", owner, k["from"]), "an agent that nobody registered", person=owner, how="a program uses a personal key for the tickets", address=k["from"], calls=k["calls in the last minute"])
    for g in program_call("https://mail-tool.osa.test:8443/grants"):
        alert(("grant", g["person"], g["product"]), "an agent that nobody registered", person=g["person"], how=f"{g['product']} may {g['may']}", since=g["since"])


if sys.argv[1:2] == ["nightly"]:   # the one task that no person gives. The schedule starts it
    print(json.dumps(program_call("https://sessions.osa.test:8443/tasks", "POST", {"agent": "nightly", "task": sys.argv[2:]}, wait=40)))
    sys.exit()
threading.Thread(target=still_connected, daemon=True).start()
print("watch is ready", flush=True)
begun, searched = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() - WEEK + 15
while True:
    try:
        look(begun)
        if time.time() - searched > WEEK:
            searched = time.time()
            search()
    except (No, OSError, ValueError) as error:
        print("later:", str(error)[:150], flush=True)
    time.sleep(2)
