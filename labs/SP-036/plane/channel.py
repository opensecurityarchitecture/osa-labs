"""The team's messages and calls. It stands in the team's own zone, so neither the company's network nor its sign-in has to work for it."""

import json
import threading
import time
from pathlib import Path

from common import No, keep, serve, stamp, still_connected
from passes import read_pass

STATE, turn = Path("/state/channel.json"), threading.RLock()
room = json.loads(STATE.read_text()) if STATE.exists() else {"messages": [], "calls": []}


def answer(call):
    says, what = read_pass(call.token, "/lab/sign.pub"), (call.method, call.path)
    who = says["who"]
    if says["role"] == "guest":
        raise No(403, "a guest has one case, and the team's messages are about all of them")
    with turn:
        if what == ("GET", "/messages"):
            return room["messages"][-30:]
        if what == ("POST", "/messages"):
            room["messages"].append({"at": stamp(), "who": who, "says": call.body["text"]})
        elif what == ("POST", "/calls"):
            room["calls"].append({"n": len(room["calls"]) + 1, "by": who, "why": call.body["why"], "begun": time.time(), "here": {who: 0}})
        elif what == ("POST", "/here"):
            if not room["calls"]:
                raise No(404, "nobody has called")
            room["calls"][-1]["here"].setdefault(who, round(time.time() - room["calls"][-1]["begun"], 1))
        elif what != ("GET", "/calls"):
            raise No(404, "there is nothing here")
        keep(STATE, room)
        return room["calls"][-1] if room["calls"] and "messages" not in call.path else {"sent": True}


threading.Thread(target=still_connected, daemon=True).start()
print("channel is ready", flush=True)
serve(answer, callers="/lab/response.pem")
