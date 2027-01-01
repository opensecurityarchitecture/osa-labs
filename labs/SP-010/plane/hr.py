"""The HR system. It has the record of everybody who works here, and each change goes to the people service, which does the rest."""

import json
import threading
import time
from pathlib import Path

import app
from common import No, keep, keep_fresh, program_call, serve, stamp

RECORDS = Path("/state/hr.json")
records = json.loads(RECORDS.read_text()) if RECORDS.exists() else {r["who"]: {"start": stamp()[:10], **r, "seen": "a passport", "told": False} for r in json.loads(Path("/seed.json").read_text())}


def tell(who):
    """The people service hears of a change at once, and again until it has answered."""
    program_call("https://people.osa.test:8443/events", "POST", {k: v for k, v in records[who].items() if k != "told"})
    records[who]["told"] = True
    keep(RECORDS, records)


def again():
    while True:
        for who in [w for w, r in list(records.items()) if not r["told"]]:
            try:
                tell(who)
            except (No, OSError) as error:
                print(who, "waits:", error, flush=True)   # the next person's record doesn't wait for this one
        time.sleep(3)


def change(who, by, **what):
    with app.lock:
        records[who] = {**records.get(who, {"who": who}), **what, "by": by, "told": False}
        keep(RECORDS, records)
        tell(who)
    return {k: v for k, v in records[who].items() if k != "told"}


def hire(call, by):
    b = call.body
    if b["who"] in records and not records[b["who"]].get("end"):
        raise No(409, f"{b['who']} has a record already")
    if b.get("manager") not in records or not b.get("seen"):
        raise No(400, "a new record needs a manager who works here, and the document that you saw")
    records.pop(b["who"], None)   # somebody who comes back gets a new record
    return change(b["who"], by, name=b.get("name") or b["who"].title() + " Lab", kind=b.get("kind", "staff"), job=b["job"], manager=b["manager"], start=b.get("start") or stamp()[:10], seen=b["seen"])


def ends(day):
    """A contract that ends today ends now, and the record says at what time. One that ends later runs until that day begins."""
    return {"end": day, "ended": stamp() if day <= stamp()[:10] else None}


def known(call):
    if call.body["who"] not in records:
        raise No(404, f"there is no record of {call.body['who']}")
    return call.body["who"]


app.WORK |= {
    "GET /": lambda call, by: {"records": [{k: r.get(k) for k in ("who", "job", "manager", "start", "end", "ended")} for r in records.values()]},
    "POST /hire": hire,
    "POST /move": lambda call, by: change(known(call), by, job=call.body["job"], manager=call.body.get("manager") or records[call.body["who"]]["manager"]),
    "POST /end": lambda call, by: change(known(call), by, **ends(call.body.get("end") or stamp()[:10])),
}

if __name__ == "__main__":
    keep_fresh()
    threading.Thread(target=again, daemon=True).start()
    print("hr is ready", flush=True)
    serve(app.answer, callers="/lab/identity-root.pem", known=None, forms=True)
