"""The approved ways out: mail, and links for a named partner. One check stands before all of them. It looks at the label, at the text itself and at who gets it, and then it lets the file go, asks for a reason, or stops it."""

import json
import threading
import time
from pathlib import Path

from common import No, keep, program_call, serve, stamp
from records import Records, prints

DATA, OUTSIDE, STATE, turn = "https://critical-data.osa.test:8443/", "https://mailboxes.labs.test:8443/", Path("/state/routes.json"), threading.RLock()
state = json.loads(STATE.read_text()) if STATE.exists() else {"links": [], "folder": []}
records, marks = Records("routes"), {}
PARTNERS, CLASSES = {"accountants.labs.test": ["vera"]}, ("public", "internal", "critical")
HOME = "The approved way: open it with `data open` from the company's computer, at home as well. For a partner, make a link with `data share`"


def known(text):
    """Which of our sets does this text come from? A record is known by its fingerprint, whatever the file is called, with or without a label, and in the middle of another text."""
    if not marks:
        marks.update(program_call(DATA + "marks"))
    found = {}
    for one in prints(text):
        if name := marks.get(one):
            found[name] = found.get(name, 0) + 1
    return found


def check(who, text, label, to, why, link=False):
    """`go`, or the reason why not. A stopped file raises an alert, and a missing reason doesn't."""
    found, place = known(text), to.rsplit("@", 1)[-1].lower()
    classes = [label] + ["critical" if name != "news" else "internal" for name in found]
    worst = max(classes, key=CLASSES.index)
    about = {"to": to, "class": worst, "sets": found, "why": why, "label": label}
    if place == "osa.test" or worst == "public":
        return {"go": True, **about}
    if place not in PARTNERS:
        records.line(who, "stopped", reason="a private or unknown address", **about)
        raise No(403, f"{worst} data doesn't go to {place}. {HOME}")
    if worst == "critical" and not link:
        records.line(who, "stopped", reason="critical data by mail", **about)
        raise No(403, f"critical data doesn't go out by mail. {HOME}")
    if not why:
        raise No(400, f"this is {worst}. Say why the partner needs it, and it goes")
    return {"go": True, **about}


def answer(call):
    who, body, parts = call.person, call.body, call.path.strip("/").split("/")
    if not who:
        raise No(401, "sign in first")
    if parts[0] == "links" and call.method == "GET" and len(parts) == 2:
        return fetch(who, int(parts[1]), "keep" in call.query)
    if who != "data-watch.osa.test":
        program_call(DATA + f"may-work?who={who}")
    if parts == ["links"] and call.method == "GET":
        return [{k: v for k, v in one.items() if k != "text"} for one in state["links"] if who in (one["by"], "ines", "omar", "data-watch.osa.test")]
    with turn:
        said = act(who, (call.method, parts[0]), parts, body)
        keep(STATE, state)
        return said


def fetch(who, n, whole):
    one = next((x for x in state["links"] if x["n"] == n), None)
    why = "there is no such link" if not one else "this link is for somebody else" if who != one["to"] else "this link has ended" if one["ends"] and one["ends"] <= stamp() else "this link is for reading. Whoever made it can allow a copy" if whole and not one["copy"] else None
    if not why and not program_call(DATA + f"at-work?who={one['by']}")["yes"]:
        why = "whoever made this link isn't at work here now. Ask the company for a new one"
    if why:
        records.line(who, "refused", what=f"link {n}", why=why)
        raise No(403, why)
    records.line(who, "fetch", what=one["set"], link=n, copy=whole)
    return {"text": one["text"], "ends": one["ends"], "for": one["to"]}


def act(who, what, parts, body):
    if what == ("POST", "send"):
        file = program_call(DATA + f"files/{int(body['file'])}") if body.get("file") else {"by": who, "text": body["text"], "class": "public", "set": "a text"}
        if file["by"] != who:
            raise No(404, "you have no such file")
        said = check(who, file["text"], file["class"], body["to"], body.get("why", ""))
        records.line(who, "send", to=body["to"], what=file["set"], count=len(file["text"].splitlines()), **{"class": said["class"], "why": said["why"]})
        if not body["to"].lower().endswith("@osa.test"):
            program_call(OUTSIDE + "mail", "POST", {"to": body["to"], "from": f"{who}@osa.test", "text": file["text"]}, pair=None)
        return {"sent to": body["to"], "class": said["class"]}
    if what == ("POST", "links") and len(parts) == 1:
        file = program_call(DATA + f"files/{int(body['file'])}")
        if file["by"] != who:
            raise No(404, "you have no such file")
        place = next((p for p, people in PARTNERS.items() if body["to"] in people), None)
        if not place:
            raise No(403, f"{body['to']} isn't a person at an approved partner")
        days = float(body["days"])
        if not 0 <= days <= 30:
            raise No(400, "a link ends within thirty days")
        said = check(who, file["text"], file["class"], f"{body['to']}@{place}", body.get("why", ""), link=True)
        one = {"n": len(state["links"]) + 1, "by": who, "to": body["to"], "set": file["set"], "class": file["class"], "text": file["text"], "copy": bool(body.get("copy")), "since": stamp(), "ends": stamp(time.time() + days * 86400)}
        records.line(who, "share", what=file["set"], to=body["to"], link=one["n"], ends=one["ends"], count=len(file["text"].splitlines()), why=said["why"])
        state["links"].append(one)
        return {"link": one["n"], "for": one["to"], "ends": one["ends"]}
    if what == ("POST", "links") and parts[2:] == ["end"]:
        one = next((x for x in state["links"] if x["n"] == int(parts[1])), None)
        if not one or who not in (one["by"], "ines", "omar"):
            raise No(404, "you have no such link")
        one["ends"] = stamp()
        records.line(who, "share", what=one["set"], to=one["to"], link=one["n"], ends=one["ends"])
        return {"ended": one["n"]}
    if what == ("POST", "folder"):
        records.line(who, "folder", what=body["name"], count=len(body["text"].splitlines()))
        state["folder"].append({"name": body["name"], "by": who, "text": body["text"], "at": stamp()})
        return {"in the folder": body["name"]}
    if what == ("GET", "scan"):   # the owner looks for copies that nobody has listed
        if who != "ines":
            raise No(403, "the owner of the data runs the scan")
        return [{"place": "the team's folder", "name": f["name"], "by": f["by"], "holds": found} for f in state["folder"] if (found := known(f["text"]))]
    raise No(404, "there is nothing here for you")


print("routes is ready", flush=True)
serve(answer, known=None)
