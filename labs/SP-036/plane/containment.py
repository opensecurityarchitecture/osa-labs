"""The isolation controls of the response team. They sit on the firewall and take an order only with a pass of the team's own sign-in, so they work while the company's is down.

A duty role may cut off one server. For a vital one it takes the commander or the deputy, and the owner has to be heard first. Every order goes into the case, and so does each item of evidence with its hash.
"""

import base64
import hashlib
import json
import re
import subprocess
import threading
import time
from pathlib import Path

from common import No, keep, note, program_call, serve, stamp
from passes import read_pass
from bucket import Archive

PLAN, ADDRESSES = json.loads(Path("/plan.json").read_text()), json.loads(Path("/addresses.json").read_text())["machines"]
CUT, CASES, turn = Path("/state/cut-off.json"), "https://incident-cases.osa.test:8443/cases", threading.RLock()
held, store = json.loads(CUT.read_text()) if CUT.exists() else {}, Archive("collector", Path("/keys/store.key").read_text().strip())


def address(server):
    at = ADDRESSES[f"{server}.osa.test"]
    return next(a for a in (at if isinstance(at, list) else [at]) if ":" not in a)


def nft(*words, fine=False):
    got = subprocess.run(["nft", *words], capture_output=True, text=True)
    if got.returncode and not fine:
        raise OSError(got.stderr.strip()[:200])
    return got.stdout


def stay_cut():
    """The firewall loads its rules again when a lab joins. Whoever is cut off stays so."""
    while True:
        with turn:
            for server in held:
                nft("add", "element", "inet", "lab", "isolated", "{", address(server), "}", fine=True)
        time.sleep(3)


def cut(server, on):
    nft("add" if on else "delete", "element", "inet", "lab", "isolated", "{", address(server), "}", fine=not on)
    if bool(re.search(rf"\b{re.escape(address(server))}\b", nft("list", "set", "inet", "lab", "isolated"))) != on:
        raise No(500, "the firewall doesn't show it")


def tell(case, who, kind, text, **more):
    return program_call(CASES, "POST", {"case": case, "who": who, "kind": kind, "text": text, **more})["written"]


def collect(server, case, who):
    """What disappears first comes first: the memory, and then the disk. The account that brings it to the store can add an item, and can't read, change or delete one."""
    items = []
    for kind, path, end in (("memory", "memory", "json"), ("disk", "image", "img")):
        got = program_call(f"https://{server}.osa.test:8443/{path}", "POST", {}, wait=60)
        data = base64.b64decode(got["data"])
        name = f"case-{case}/{server}-{kind}-{got['at'].replace(':', '').replace('-', '')}.{end}"
        code, text, _ = store.call("PUT", f"/evidence/{name}", body=data)
        if code != 200:
            raise No(502, f"the evidence store refused the {kind}: {code} {text.decode(errors='replace')[:150]}")
        item = {"name": name, "kind": kind, "server": server, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "collected": got["at"], "by": who}
        tell(case, who, "evidence", f"{kind} of {server}", item=item, server=server, more={"sha256": item["sha256"], "name": name})
        items.append(item)
    return items


def answer(call):
    order, body = call.path.strip("/"), call.body
    try:
        says = read_pass(call.token, "/lab/sign.pub")
    except No as no:
        note("/evidence/orders.jsonl", who=call.person, order=order, server=body.get("server"), done=False, answer=no.why)
        note("/evidence/alerts.jsonl", alert="an order came without a pass of the response team", to="omar", who=call.person, order=order, server=body.get("server"))
        raise No(403, "these controls take orders from the response team's own sign-in alone") from None
    who, role, server, why = says["who"], says["role"], body.get("server"), body.get("why", "")
    if (call.method, order) == ("GET", "isolated"):
        return held
    try:
        if server not in PLAN["systems"]:
            raise No(404, "the plan doesn't list that system")
        vital = PLAN["systems"][server]["vital"]
        need = PLAN["may"]["isolate a vital system" if order == "isolate" and vital else order]
        if role not in need:
            raise No(403, f"{server} is vital. {' or '.join(n.capitalize() for n, p in PLAN['people'].items() if p['does'] in need)} decides, once the owner has been heard" if order == "isolate" and vital else f"{order}: that is for the {' or the '.join(need)}")
        case = program_call(f"{CASES}/{body['case']}")
        if order == "isolate" and vital and not case["owner heard"]:
            raise No(409, f"the case has no word from {PLAN['systems'][server]['owner'].capitalize()}, who owns {server}. Hear the owner first")
        with turn:
            if order == "isolate":
                cut(server, True)
                held[server] = {"since": stamp(), "by": who, "case": case["n"], "why": why}
                said = {"cut off": server, "still reaches it": "the isolation controls"}
            elif order == "release":
                cut(server, False)
                held.pop(server, None)
                said = {"back": server}
            elif order == "rebuild":
                if server not in held:
                    raise No(409, f"{server} isn't cut off. A server is rebuilt while nobody reaches it")
                said = program_call(f"https://{server}.osa.test:8443/rebuild", "POST", {})
            elif order == "look":
                said = program_call(f"https://{server}.osa.test:8443/health", wait=6)
            else:
                said = {"items": collect(server, case["n"], who)}
            keep(CUT, held)
        if order not in ("collect", "look"):
            tell(case["n"], who, "order", f"{order} {server}" + (f": {why}" if why else ""), server=server)
    except KeyError:
        raise No(400, "an order is one of look, isolate, release, collect and rebuild, with a server and a case") from None
    except No as no:
        note("/evidence/orders.jsonl", who=who, order=order, server=server, why=why, done=False, answer=no.why)
        raise
    note("/evidence/orders.jsonl", who=who, order=order, server=server, case=case["n"], why=why, done=True)
    return said


for name in PLAN["systems"]:   # what the state doesn't name isn't cut off
    if name not in held:
        nft("delete", "element", "inet", "lab", "isolated", "{", address(name), "}", fine=True)
threading.Thread(target=stay_cut, daemon=True).start()
serve(answer, port=8451, ready="containment is ready")   # SP-017's firewall program has 8445 on the same machine
