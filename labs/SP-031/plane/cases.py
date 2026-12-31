"""The case system of incident response. A case begins with a signed call from the alert queue. It also knows which changes are planned."""

import json
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, serve, signed, stamp

STORE = Path("/state/cases.json")
KINDS = ("accounts", "logging")   # as in allowed.json
kept, lock = json.loads(STORE.read_text()) if STORE.exists() else {"cases": [], "changes": []}, threading.Lock()


def answer(call):
    with lock:
        if (call.method, call.path) == ("POST", "/cases"):
            if call.program != "console" or not signed(call.raw, call.signature, "/lab/case.pub"):
                raise No(403, "a case begins with a call that the alert queue signed")
            kept["cases"].append({"case": f"INC-{len(kept['cases']) + 1}", "opened": stamp(), **call.body})
            keep(STORE, kept)
            return {"case": kept["cases"][-1]["case"]}
        if (call.method, call.path) == ("POST", "/changes") and call.person and call.issuer == "lab CA":
            now, about = time.time(), [call.body.get(k) for k in ("machine", "kind", "what")]
            if not all(isinstance(x, str) and 0 < len(x) <= 200 for x in about) or not str(call.body.get("minutes")).isdecimal() or not 0 < int(call.body["minutes"]) <= 480:
                raise No(400, "a planned change names a machine, a number of minutes up to 480, a kind of work and what you'll do")
            if call.body["kind"] not in KINDS:   # with another word it would quieten nothing, and nobody would know why
                raise No(400, f"the kind of work is one of {', '.join(KINDS)}")
            kept["changes"].append({"id": f"CHG-{len(kept['changes']) + 1}", "who": call.person, "machine": call.body["machine"], "kind": call.body["kind"], "what": call.body["what"], "from": stamp(now), "until": stamp(now + 60 * int(call.body["minutes"]))})
            keep(STORE, kept)
            return kept["changes"][-1]
        if call.method == "GET" and (call.person or call.program == "automation") and call.path in ("/cases", "/changes"):
            return kept[call.path[1:]][-50:]
    raise No(403, "not for you")


keep_fresh()
print("cases is ready", flush=True)
serve(answer, callers="/lab/people.pem")
