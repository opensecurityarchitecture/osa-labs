"""
The data behind the plans. Two questions for each call: is this the one program that may ask, by its certificate, and may the person in the grant see this record?
The network that the call came from answers neither.
"""

import json
import threading
from pathlib import Path

from common import No, keep, keep_fresh, serve
from zero import Settings, Tell

FILE, FIRST = Path("/state/plans.json"), Path("/lab/plans.json")
settings, tell, turn = Settings(), Tell("/evidence/plans-data.jsonl"), threading.Lock()


def answer(call):
    number, action = call.path.strip("/"), "read" if call.method == "GET" else "change"
    if call.program != "plans":
        tell(event="data refused", by=call.program or call.person or "nobody", record=number[:20], why="another program", address=call.address)
        raise No(403, "this service answers one application")
    grant = (call.headers.get("Authorization") or "").removeprefix("Grant ")
    try:
        said = settings.good(grant, "plans", action)
    except No as no:
        tell(event="data refused", by=call.program, record=number[:20], why=no.why)
        raise
    who = said["sub"]
    with turn:
        plans = json.loads((FILE if FILE.exists() else FIRST).read_text())
        if not number:
            return {"plans": [{"plan": int(n), "title": p["title"]} for n, p in plans.items() if who in p["readers"]]}
        plan = plans.get(number)
        if not plan or who not in plan["readers"]:   # the caller hears the same for both, and the record tells them apart
            tell(event="data refused", by=call.program, who=who, record=number[:20], why="there is no such record" if not plan else "this person has no right to the record", decision=said["jti"])
            raise No(404, "there is no such plan")
        if action == "change":
            plan["note"] = str(call.body["note"])[:300]
            keep(FILE, plans)
    tell(event="data read" if action == "read" else "data changed", by=call.program, who=who, record=number, decision=said["jti"])
    return {"plan": int(number), "title": plan["title"], "holds": "confidential", "text": plan["text"], "note": plan.get("note")}


if __name__ == "__main__":
    keep_fresh()
    settings.follow()
    print("plans-data is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None)
