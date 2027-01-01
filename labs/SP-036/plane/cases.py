"""The case system. It has two doors: one for the response team, with a pass of its own sign-in, and one for the company, which takes an alert or a report and shows nothing.

Every line of a case carries the hash of the line before, and the case system keeps the last hash and the count for itself. So a line that somebody changes or cuts off later stands out. A clock runs for each legal duty from the moment that the law names.
"""

import hashlib
import json
import threading
import time
from pathlib import Path

from common import No, keep, note, program_call, serve, sign, signed, stamp, still_connected
from passes import HOUR, read_pass

PLAN, DUTIES, STATE = json.loads(Path("/plan.json").read_text()), json.loads(Path("/duties.json").read_text()), Path("/state/cases.json")
MAY, turn = PLAN["may"], threading.RLock()
cases = json.loads(STATE.read_text()) if STATE.exists() else {}
COUNSEL_AFTER = 6   # hours until somebody asks why the lawyer hasn't seen the case


def write(case, who, kind, text, **more):
    """A new line in the record of a case. It carries the hash of the line before."""
    file = Path(f"/evidence/case-{case['n']}.jsonl")
    before = case.get("last hash", "the first line")
    line = {"at": stamp(), "who": who, "kind": kind, "text": text, **more, "before": before}
    line["hash"] = hashlib.sha256(json.dumps(line, sort_keys=True).encode()).hexdigest()
    with file.open("a") as out:
        out.write(json.dumps(line, ensure_ascii=False) + "\n")
    case["last hash"], case["count"] = line["hash"], case.get("count", 0) + 1
    return line


def lines(case):
    return [json.loads(x) for x in Path(f"/evidence/case-{case['n']}.jsonl").read_text().splitlines()]


def unchanged(case):
    before = "the first line"
    for n, line in enumerate(lines(case), 1):
        got = line.pop("hash")
        if line["before"] != before or hashlib.sha256(json.dumps(line, sort_keys=True).encode()).hexdigest() != got:
            return {"unchanged": False, "first line that differs": n}
        before = got
    if (before, len(lines(case))) != (case["last hash"], case["count"]):   # a record that somebody wrote again from the start, or cut off at its end
        return {"unchanged": False, "lines": len(lines(case)), "lines that were written": case["count"]}
    return {"unchanged": True, "lines": case["count"]}


def alert(text, to, **what):
    note("/evidence/alerts.jsonl", alert=text, to=to, **what)


def opened(title, server, signal, by):
    n = max([c["n"] for c in cases.values()], default=0) + 1
    case = cases[str(n)] = {"n": n, "title": title, "systems": [server] if server else [], "signal": signal, "opened": time.time(), "aware": None, "classified": None, "severity": None, "status": "open", "taken by": None,
                            "duties": {}, "counsel": None, "owner heard": [], "items": [], "actions": [], "told": []}
    write(case, by, "opened", title, signal=signal)
    alert("a new case", "omar", case=n, title=title, server=server, since=signal)
    return case


def due(case, duty):
    """The law names the moment that a duty runs from. A duty that waits for that moment has no end yet."""
    says, end = DUTIES[duty], lambda one: case[one["from"]] + one["hours"] * HOUR if case[one["from"]] else None
    at, most = end(says), end(says["at most"]) if "at most" in says else None
    return at if not most or not at or case["classified"] > most else min(at, most)


def shown(case, whole=False):
    clock = {d: {"name": DUTIES[d]["name"], "state": x["state"], **({"due": stamp(due(case, d)), "hours left": round((due(case, d) - time.time()) / HOUR, 1) if x["state"] != "sent" else None} if due(case, d) else {"due": f"runs once the case is {DUTIES[d]['from']}"}),
                 **({"receipt": x["receipt"], "hours to spare": x["to spare"]} if x["state"] == "sent" else {})} for d, x in case["duties"].items()}
    return {**{k: case[k] for k in ("n", "title", "systems", "severity", "status", "taken by", "signal", "owner heard", "items", "actions")}, **{k: stamp(case[k]) if case[k] else None for k in ("opened", "aware", "classified", "counsel")},
            "duties": clock, **({"lines": lines(case)} if whole else {})}


def of(call, says, n):
    case = cases.get(str(max((c["n"] for c in cases.values() if says["cases"] == "all" or c["n"] in says["cases"]), default=0) if n == "last" else n)) or No(404, "there is no such case")
    if isinstance(case, No):
        raise case
    if says["cases"] != "all" and case["n"] not in says["cases"]:
        alert("somebody asked for a case that isn't theirs", "omar", case=case["n"], who=says["who"])
        raise No(403, "this pass is for another case")
    return case


def only(says, what):
    if says["role"] not in MAY[what]:
        raise No(403, f"{what}: that is for the {' or the '.join(MAY[what])}")


def report(case, duty):
    """The first report, from the facts in the case. What isn't known yet says so, since a first report may be incomplete."""
    return {"company": "Parcels of OSA, a made-up company", "duty": DUTIES[duty]["name"], "to": DUTIES[duty]["to"], "what happened": case["title"], "aware since": stamp(case["aware"]) if case["aware"] else None, "systems": case["systems"] or ["not known yet"],
            "severity": case["severity"] or "not known yet", "contact": f"June, {PLAN['people']['june']['phones'][0]}", "case": case["n"]}


def act(call, says):
    who, role, words = says["who"], says["role"], call.path.strip("/").split("/")
    if words == ["plan"]:
        return PLAN
    if words == ["cases"] and call.method == "GET":
        return [shown(c) for c in cases.values() if says["cases"] == "all" or c["n"] in says["cases"]]
    case, what, body = of(call, says, words[1]), (words[2:] or [""])[0], call.body
    if call.method == "GET":
        return unchanged(case) if what == "check" else shown(case, True)
    if case["status"] == "closed":
        raise No(409, "this case is closed")
    if role == "guest" and what != "notes":
        raise No(403, "a guest reads the case and writes notes")
    if what in ("take", "assess"):
        only(says, "take a case")
    if what == "take":   # from here on the company is aware, and most duties run from this moment
        case["aware"], case["taken by"] = case["aware"] or time.time(), who
        write(case, who, "aware", f"{who} looked at it, so the company is aware from now on")
    elif what == "notes":
        write(case, who, "owner" if role == "owner" else "fact", body["text"])
        if role == "owner":
            case["owner heard"].append(body["text"])
    elif what == "decide":
        only(says, "release")
        write(case, who, "decision", body["text"])
    elif what == "assess":
        yes = set(body["yes"])
        if strange := yes - set(PLAN["criteria"]):
            raise No(400, f"the plan doesn't know {', '.join(strange)}. It asks: {', '.join(PLAN['criteria'])}")
        case["severity"] = 1 if "directory" in yes or {"spreading", "vital"} <= yes else 2 if yes & {"spreading", "vital"} else 3 if "personal" in yes else 4
        case["aware"], case["classified"] = case["aware"] or time.time(), case["classified"] or time.time()
        write(case, who, "assessed", f"severity {case['severity']}", yes=sorted(yes))
    elif what == "duties":
        only(says, "speak for the company")
        case["counsel"] = case["counsel"] or time.time()
        for d in body["duties"]:
            DUTIES[d]
            case["duties"].setdefault(d, {"state": "open", "told": []})
        write(case, who, "duties", ", ".join(DUTIES[d]["name"] for d in body["duties"]) or "no duty to report")
    elif what == "draft":
        text = report(case, body["duty"])
        case["duties"][body["duty"]].update(state="ready", ready=time.time())
        write(case, who, "draft", DUTIES[body["duty"]]["name"])
        return text
    elif what == "send":
        only(says, "speak for the company")
        duty = body["duty"]
        got = program_call("https://regulator.labs.test:8443/reports", "POST", report(case, duty), pair=None)
        case["duties"][duty].update(state="sent", receipt=got["receipt"], sent=time.time(), **{"to spare": round((due(case, duty) - time.time()) / HOUR, 1) if due(case, duty) else None})
        write(case, who, "sent", DUTIES[duty]["name"], receipt=got["receipt"])
    elif what == "tell":
        only(says, "speak for the company")
        text = json.dumps({"says": body["text"]}).encode()
        program_call("https://status.labs.test:8443/", "POST", text, {"X-Signature": sign(text, "/keys/statements.pem")}, pair=None)
        case["told"].append(body["text"])
        write(case, who, "statement", body["text"])
    elif what == "actions":
        one = next((a for a in case["actions"] if a["what"] == body["what"]), None)   # the same words again fill in what was missing
        if not one:
            case["actions"].append(one := {"n": len(case["actions"]) + 1, "what": body["what"], "done": False})
        one.update({k: body.get(k) for k in ("owner", "by", "test")})
        write(case, who, "action", body["what"], owner=body.get("owner"), by=body.get("by"), test=body.get("test"))
    elif what == "done":
        one = case["actions"][int(body["n"]) - 1]
        if not body.get("seen"):
            raise No(400, "an action is done once its test has passed. Say what the test showed")
        one.update(done=True, seen=body["seen"])
        write(case, who, "action done", one["what"], seen=body["seen"])
    elif what == "close":
        only(says, "close")
        late = [DUTIES[d]["name"] for d, x in case["duties"].items() if x["state"] != "sent"]
        lacks = [a["what"] for a in case["actions"] if not (a["owner"] and a["by"] and a["test"])]
        if late or lacks:
            raise No(409, "; ".join([*(f"{x} hasn't been sent" for x in late), *(f"\"{x}\" needs an owner, a date and a test" for x in lacks)]))
        case["status"] = "closed"
        write(case, who, "closed", body.get("why", ""))
    else:
        raise No(404, "there is nothing here")
    return shown(case)


def inside(call):
    with turn:
        if call.person == "containment.osa.test" and call.method == "POST":   # the controls write down what they did
            case = cases.get(str(call.body["case"])) or cases[str(max(c["n"] for c in cases.values()))]
            write(case, call.body["who"], call.body["kind"], call.body["text"], **call.body.get("more", {}))
            if "item" in call.body:
                case["items"].append(call.body["item"])
            if call.body.get("server") and call.body["server"] not in case["systems"]:
                case["systems"].append(call.body["server"])
            said = {"written": case["n"]}
        elif call.person == "containment.osa.test":
            case = of(call, {"cases": "all"}, call.path.rsplit("/", 1)[1])
            return shown(case)
        else:
            said = act(call, read_pass(call.token, "/lab/sign.pub"))
        keep(STATE, cases)
        return said


def door(call):
    with turn:
        if (call.method, call.path) == ("POST", "/alerts"):
            if not signed(call.raw, call.signature, "/lab/watcher.pub"):
                alert("an alert without the watcher's signature was refused", "omar", address=call.address)
                raise No(403, "an alert carries the signature of the monitoring")
            one = call.body
            case = next((c for c in cases.values() if c["status"] == "open" and c["title"] == one["alert"] and one["server"] in c["systems"]), None) or opened(one["alert"], one["server"], one["seen"], "the watcher")
            write(case, "the watcher", "fact", json.dumps({k: v for k, v in one.items() if k not in ("alert", "server", "seen")}))
        elif (call.method, call.path) == ("POST", "/reports"):   # whoever reports gets a number and an answer, and sees nothing of the case
            case = opened(f"{call.body['who']} reports: {call.body['text']}"[:200], None, stamp(), call.body["who"])
            write(case, "the case system", "fact", "the name is the caller's own word, since this door also works while the company's sign-in is off")
        else:
            raise No(404, "this door takes alerts and reports, and shows nothing")
        keep(STATE, cases)
        return {"case": case["n"], "answer": "Thank you. Leave everything as it is, and keep the power on. Omar looks at it now and calls you back"}


def clock():
    """Each second: is a report due soon or late, and has the lawyer seen every case that somebody has taken?"""
    while True:
        time.sleep(1)
        with turn:
            for case in cases.values():
                if case["status"] != "open":
                    continue
                if case["aware"] and not case["counsel"] and "counsel" not in case["told"] and time.time() - case["aware"] > COUNSEL_AFTER * HOUR:
                    case["told"].append("counsel")
                    alert("nobody has asked the lawyer about this case", "june", case=case["n"], aware=stamp(case["aware"]), hours=COUNSEL_AFTER)
                for d, x in case["duties"].items():
                    end = due(case, d)
                    if not end or x["state"] == "sent":
                        continue
                    begun = case[DUTIES[d]["from"]]
                    for step, at in (("half of the time is over", begun + (end - begun) / 2), ("a report is late", end)):
                        if time.time() > at and step not in x["told"]:
                            x["told"].append(step)
                            alert(step, "june", case=case["n"], duty=DUTIES[d]["name"], due=stamp(end))
            keep(STATE, cases)


threading.Thread(target=still_connected, daemon=True).start()
threading.Thread(target=clock, daemon=True).start()
threading.Thread(target=lambda: serve(door, port=8444, known=False), daemon=True).start()
print("cases is ready", flush=True)
serve(inside, callers="/lab/response.pem")
