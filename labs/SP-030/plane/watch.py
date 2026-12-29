"""
Reads the gateway's record of each call, and raises an alert with the client's name for four things: a client that goes through records one by one, a client that is
refused again and again, a customer who reached a day's limit, and a call that looks for a way to an address of ours. It also says when the record stops growing.
"""

import json
import os
import time
from pathlib import Path

from common import note

CALLS, SERVICE, ALERTS, STATE = Path("/evidence/calls/calls.jsonl"), Path("/evidence/service.jsonl"), "/evidence/alerts.jsonl", Path("/state/watch.json")
RECORDS, REFUSALS, SPAN, QUIET = int(os.environ.get("RECORDS", "60")), int(os.environ.get("REFUSALS", "20")), 300, 900


class Follow:
    """The lines that a file has gained."""

    def __init__(self, path, at=0):
        self.path, self.at = path, at

    def lines(self):
        if not self.path.exists():
            return []
        if self.path.stat().st_size < self.at:
            self.at = 0
        with self.path.open("rb") as file:
            file.seek(self.at)
            data = file.read()
        whole = data[:data.rfind(b"\n") + 1]
        self.at += len(whole)
        out = []
        for line in whole.splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                note(ALERTS, alert="a line of the record can't be read", case="omar")
        return out


def judge(recent, told, now):
    """What the last five minutes of calls add up to, for each client."""
    out = []
    for client in {c["client"] for _, c in recent if c["client"]}:
        own = [c for _, c in recent if c["client"] == client]
        records, refused = {c["record"] for c in own if c["record"]}, [c for c in own if c["status"] in (401, 403, 404)]
        for what, seen, limit in (("a client reads one record after another", len(records), RECORDS), ("a client is refused again and again", len(refused), REFUSALS)):
            if seen >= limit and now - told.get(f"{client} {what}", 0) > SPAN:
                told[f"{client} {what}"] = now
                out.append({"alert": what, "client": client, "people": sorted({c["who"] for c in own})[:5], "times": seen, "in minutes": SPAN // 60, "from": sorted({c["from"] for c in own})[:5]})
    return out


def main():
    state = json.loads(STATE.read_text()) if STATE.exists() else {"calls": 0, "service": 0}
    calls, service, recent, told, last = Follow(CALLS, state["calls"]), Follow(SERVICE, state["service"]), [], {}, time.time()
    print("api-watch is ready", flush=True)
    while True:
        now = time.time()
        fresh = calls.lines()
        last = now if fresh else last
        recent = [(at, c) for at, c in recent if at > now - SPAN] + [(now, c) for c in fresh]
        for found in judge(recent, told, now):
            note(ALERTS, case="omar", **found)
        for c in service.lines():
            if c["answer"] == 429:
                note(ALERTS, alert="a customer reached a day's limit", who=c["who"], client=c["client"], operation=c["operation"], why=c["why"], case="omar")
            elif c["answer"] == 502 and "403" in c["why"]:   # the proxy said no
                note(ALERTS, alert="a call asked the service to fetch an address that isn't allowed", who=c["who"], client=c["client"], txn=c["txn"], case="omar")
        if now - last > QUIET:
            last = now
            note(ALERTS, alert=f"the gateway has recorded no call for {QUIET // 60} minutes", case="omar")
        STATE.write_text(json.dumps({"calls": calls.at, "service": service.at}))
        time.sleep(2)


if __name__ == "__main__":
    main()
