"""The isolation controls. They sit on the firewall, and take an order only when the signed list allows it.

The response automation may save the state of a machine, end its sessions and cut it off, up to a number each hour, and never on a vital machine.
A person of the monitoring team may do the same to any machine but a vital one, and is the only one who may let a machine back in.
"""

import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, program_call, serve, signed, stamp
from monitoring import more, tell

LIST, INVENTORY = Path("/list/allowed.json"), json.loads(Path("/inventory.json").read_text())
CUT, ORDERS = Path("/state/cut-off.json"), "/evidence/orders.jsonl"
held, broken = json.loads(CUT.read_text()) if CUT.exists() else {}, []
turn = threading.RLock()


def allowed():
    text = LIST.read_bytes()
    if not signed(text, Path("/list/allowed.sig").read_text(), "/lab/manager.pub"):
        why = "the list of automatic actions doesn't carry the manager's signature, so nothing is automatic"
        if not broken:   # an alert of its own, once
            broken.append(stamp())
            tell("order-refused", why, program="isolation")
        raise No(403, why)
    broken.clear()
    return json.loads(text)


def this_hour():
    """How often a program cut something off in the last hour. It counts on the record, so a restart changes nothing."""
    since = stamp(time.time() - 3600)
    done = [json.loads(line) for line in open(ORDERS)] if os.path.exists(ORDERS) else []
    return sum(o["order"] == "isolate" and o["done"] and o["who"] in {"automation"} | more() and o["time"] > since for o in done)


def nft(*words, fine=False):
    got = subprocess.run(["nft", *words], capture_output=True, text=True)
    if got.returncode and not fine:
        raise OSError(got.stderr.strip()[:200])


def stay_cut():
    """The firewall loads its rules again when a lab joins. Whoever is cut off stays so."""
    while True:
        with turn:   # a machine that is let in at this moment would be cut off again for good
            for about in held.values():
                nft("add", "element", "inet", "lab", "isolated", "{", about["address"], "}", fine=True)
        time.sleep(3)


def carry_out(order, machine, who, why):
    about = INVENTORY[machine]
    agent = f"https://{machine}.osa.test:8443"
    if order == "state":
        file = f"/evidence/state/{machine}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.json"
        Path(file).write_text(json.dumps({"saved": stamp(), "for": why, **program_call(f"{agent}/state")}, indent=1))
        return {"saved": Path(file).name}
    if order == "end-sessions":
        return program_call(f"{agent}/sessions/end", "POST", {})
    with turn:
        if order == "isolate":
            nft("add", "element", "inet", "lab", "isolated", "{", about["address"], "}")
            held[machine] = {"address": about["address"], "since": stamp(), "by": who, "why": why}
        else:
            nft("delete", "element", "inet", "lab", "isolated", "{", about["address"], "}", fine=True)
            held.pop(machine, None)
        keep(CUT, held)
        there = subprocess.run(["nft", "list", "set", "inet", "lab", "isolated"], capture_output=True, text=True).stdout
    if (order == "isolate") != bool(re.search(rf"\b{re.escape(about['address'])}\b", there)):
        raise No(500, f"the firewall doesn't show it: {order} {machine}")
    return {"isolated": sorted(held)}


def answer(call):
    analyst = call.person if call.issuer == "monitoring CA" else None
    who = call.program if call.program in {"automation"} | more() else analyst
    if not who:
        raise No(403, "the isolation controls take orders from the response automation and the monitoring team")
    if (call.method, call.path) == ("GET", "/allowed"):
        return {"signed by": "grace", **allowed()}
    if (call.method, call.path) == ("GET", "/isolated"):
        return held
    order, machine, why = call.path.strip("/"), call.body.get("machine"), call.body.get("why", "")
    try:
        if order not in ("state", "end-sessions", "isolate", "release"):
            raise No(403, f"{order} isn't something that the isolation controls do. They save a state, end sessions, cut a machine off and let it back in")
        if machine not in INVENTORY:
            raise No(404, "no such machine in the inventory")
        if INVENTORY[machine]["vital"] and order not in ("state", "release"):
            raise No(403, f"{machine} is vital. Call its owner, {INVENTORY[machine]['owner']}, and decide together")
        if not analyst:
            rules = allowed()
            if order not in (rules["may"] if who == "automation" else rules.get("other programs", {}).get(who, [])):
                raise No(403, f"the signed list doesn't let a program do this: {order}")
            if order == "isolate" and (done := this_hour()) >= rules["isolations an hour"]:
                raise No(429, f"{done} isolations this hour, and the list allows no more. Call {rules['for anything else, call']}")
        said = carry_out(order, machine, who, why)
    except No as no:
        note(ORDERS, who=who, order=order, machine=machine, why=why, done=False, answer=no.why)
        tell("order-refused", f"{who} ordered {order} on {machine}, and was refused: {no.why}", host=machine or "none", program="isolation")
        raise
    note(ORDERS, who=who, order=order, machine=machine, why=why, done=True, answer=said)
    return said


keep_fresh()
threading.Thread(target=stay_cut, daemon=True).start()
print("isolation is ready", flush=True)
serve(answer, callers="/lab/people.pem")
