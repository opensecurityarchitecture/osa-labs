"""Every mailbox outside: the partner's, and the private ones. It keeps what arrives, and answers a letter that asks to delete something."""

import json
from pathlib import Path

from common import No, keep, serve, stamp

STATE = Path("/state/outside.json")
state = json.loads(STATE.read_text()) if STATE.exists() else {"mail": []}


def answer(call):
    if (call.method, call.path) == ("POST", "/mail"):
        state["mail"].append({**call.body, "at": stamp()})
        said = {"taken": True}
    elif (call.method, call.path) == ("POST", "/please-delete"):
        before = len(state["mail"])
        state["mail"] = [m for m in state["mail"] if m["to"] != call.body["to"]]
        said = {"reply": f"We have deleted {before - len(state['mail'])} messages and kept no copy", "from": call.body["to"], "at": stamp()}
    else:
        raise No(404, "there is nothing here")
    keep(STATE, state)
    return said


print("outside is ready", flush=True)
serve(answer, known=False)
