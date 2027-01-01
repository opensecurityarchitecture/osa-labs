"""The critical data, and who may open it. HR keeps the staff list here, an owner answers for each set, and a manager decides about a large export. Every use becomes a record first."""

import hashlib
import json
import threading
from pathlib import Path

from common import No, keep, serve, stamp
from records import Records, prints

SETS, STATE, turn = json.loads(Path("/first/sets.json").read_text()), Path("/state/data.json"), threading.RLock()
state = json.loads(STATE.read_text()) if STATE.exists() else {"staff": json.loads(Path("/first/staff.json").read_text()), "files": [], "waiting": [], "secrets": {"partner transfer": 1}}
records, FREE, DAY = Records("data"), 20, 400   # records that one person takes out in a day with nobody's yes, and all that one person uses in a day
ROUTES, CASES, WATCH, TEAM = "routes.osa.test", "data-cases.osa.test", "data-watch.osa.test", ("grace", "hana", "june")
WORDS = ("steel", "oak", "glass", "wool", "brass", "cork", "linen", "slate")


def record(name, n):
    """Made-up text, the same each time."""
    h = hashlib.sha256(f"{name} {n}".encode()).digest()
    return f"{name}/{n}: {WORDS[h[0] % 8]} {WORDS[h[1] % 8]} {h[2]}-{h[3]}, {h[4] % 90 + 10} pieces"


def hour():
    """The hour of the day. An exercise can make it night."""
    try:
        return int(Path("/lab/hour").read_text())
    except (OSError, ValueError):
        return 10


def refuse(who, why, code=403, **what):
    records.line(who, "refused", why=why, hour=hour(), **what)
    raise No(code, why)


def none(why):
    raise No(404, why)


def staff(who):
    one = state["staff"].get(who)
    if not one:
        refuse(who, "you aren't on the staff list")
    if one.get("closed"):
        refuse(who, f"this account was closed on {one['closed'][:10]}")
    if one.get("suspended"):
        refuse(who, f"access is suspended in case {one['suspended']}. {one['contact']} explains it to you")
    if not one["checks"]:
        refuse(who, "HR hasn't finished the checks for this person")
    if not one["signed"]:
        refuse(who, "this person hasn't read and signed the notice yet")
    return one


def span(words, most):
    first, _, last = str(words).partition("-")
    first, last = int(first), int(last or first)
    if not 1 <= first <= last <= most:
        raise No(400, f"this set has the records 1 to {most}")
    return first, last


def may(who, name):
    one = staff(who)
    if name not in SETS:
        raise No(404, "there is no such set")
    if one["role"] not in SETS[name]["roles"]:
        refuse(who, f"{name} isn't open to the role {one['role']}. Ask {SETS[name]['owner']}, who owns it", what=name, role=one["role"])
    if SETS[name]["class"] == "critical" and name not in one.get("allowed", [name]):
        refuse(who, f"{SETS[name]['owner']} owns {name}, and hasn't agreed yet that you may use it", what=name, role=one["role"])
    return one


def take(who, name, words, act, **what):
    """Opens or exports, once the record of it is safe."""
    one, (first, last) = may(who, name), span(words, SETS[name]["records"])
    n, today = last - first + 1, stamp()[:10]
    used = one.setdefault("used", {}).get(today, 0)
    if used + n > DAY:
        refuse(who, f"that would be more than {DAY} records in one day", what=name, role=one["role"])
    decoys = [d for d in SETS[name].get("decoys", []) if first <= d <= last]
    records.line(who, act, what=name, records=f"{first}-{last}", count=n, role=one["role"], hour=hour(), **({"decoy": decoys} if decoys else {}), **what)
    one["used"] = {today: used + n}
    return "\n".join(record(name, i) for i in range(first, last + 1))


def export(who, name, words, why, approved=None):
    text = take(who, name, words, "export", why=why, **({"approved by": approved} if approved else {}))
    file = {"n": len(state["files"]) + 1, "by": who, "set": name, "class": SETS[name]["class"], "text": text, "at": stamp()}
    state["files"].append(file)
    return {"file": file["n"], "label": file["class"], "records": text.count("\n") + 1}


def answer(call):
    who, what, body = call.person, (call.method, call.path), call.body
    with turn:
        said = act(who, what, body, call)
        keep(STATE, state)
        return said


def act(who, what, body, call):
    if what == ("GET", "/sets"):
        return {k: {x: s[x] for x in ("class", "owner", "where", "records", "what")} for k, s in SETS.items()}
    if what == ("GET", "/notice"):
        return json.loads(Path("/first/notice.json").read_text())
    if what == ("POST", "/open"):
        return {"text": take(who, body["set"], body["records"], "open")}
    if what == ("POST", "/export"):
        one, today = may(who, body["set"]), stamp()[:10]
        first, last = span(body["records"], SETS[body["set"]]["records"])
        free = one.get("free", {}).get(today, 0) + last - first + 1   # small ones add up, so that nobody takes a large one in parts
        if free <= FREE or SETS[body["set"]]["class"] == "public":
            done = export(who, body["set"], body["records"], body.get("why", ""))
            if SETS[body["set"]]["class"] != "public":
                one["free"] = {today: free}
            return done
        if not body.get("why"):
            raise No(400, f"more than {FREE} records in one day need a reason, and a manager's yes")
        one = {"n": len(state["waiting"]) + 1, "state": "waits", "who": who, "set": body["set"], "records": body["records"], "why": body["why"], "asked": stamp()}
        records.line(who, "export", what=body["set"], records=body["records"], count=0, why=body["why"], waits=one["n"], hour=hour())
        state["waiting"].append(one)
        return {"waits for a manager": one["n"]}
    if what == ("GET", "/waiting"):
        return [w for w in state["waiting"] if w["state"] == "waits" and (who == w["who"] or state["staff"].get(who, {}).get("role") == "manager")]
    if what == ("POST", "/decide"):
        one = next((w for w in state["waiting"] if w["n"] == int(body["n"]) and w["state"] == "waits"), None)
        if not one:
            raise No(404, "nothing with that number waits")
        if staff(who)["role"] != "manager" or who == one["who"]:
            refuse(who, "a manager decides, and nobody decides about their own export")
        records.line(who, "decide", what=one["set"], about=one["who"], yes=bool(body["yes"]), why=body["why"], request=one["n"])
        one.update(state="yes" if body["yes"] else "no", by=who, answer=body["why"])
        if body["yes"]:
            one["file"] = export(one["who"], one["set"], one["records"], one["why"], approved=who)["file"]
        return one
    if call.path.startswith("/files/"):
        file = next((f for f in state["files"] if f["n"] == int(call.path.split("/")[2])), None)
        if not file or who not in (file["by"], ROUTES):
            raise No(404, "you have no such file")
        if who != ROUTES:
            records.line(who, "open", what=file["set"], file=file["n"], count=file["text"].count("\n") + 1, role=staff(who)["role"], hour=hour())
        return file
    if what == ("GET", "/files"):
        staff(who)
        return [{k: f[k] for k in ("n", "set", "class", "at")} for f in state["files"] if f["by"] == who]
    if what == ("GET", "/marks") and who == ROUTES:   # a fingerprint of each record, so that a copy without its label is still known
        return {prints(record(name, n).split(": ")[1])[0]: name for name, s in SETS.items() if s["class"] != "public" for n in range(1, s["records"] + 1)}
    if what == ("GET", "/staff"):
        if who not in (*TEAM, "mei", "omar", ROUTES, CASES, WATCH):
            refuse(who, "HR, the case team and the administrators see the staff list")
        if who in state["staff"]:
            staff(who)
        return state["staff"]
    if what == ("GET", "/may-work"):   # the approved routes ask this before they do anything for a person
        staff(call.query["who"])
        return {"yes": True}
    if what == ("GET", "/at-work") and who in (ROUTES, CASES, WATCH):   # the same question without a line in the records
        one = state["staff"].get(call.query["who"], {})
        return {"yes": bool(one) and not one.get("closed") and not one.get("suspended"), "suspended": bool(one.get("suspended")) and not one.get("closed")}
    if what == ("POST", "/allow"):   # HR names the role, and the owner of the data agrees
        one = state["staff"].get(body["who"]) or refuse(who, "HR hasn't put that person on the staff list")
        own = [n for n, s in SETS.items() if s["class"] == "critical" and s["owner"] == who and one["role"] in s["roles"]]
        if not own or who == body["who"] or not staff(who):
            refuse(who, "the owner of a set agrees who may use it, and never for themselves")
        records.line(who, "staff", about=body["who"], change=f"may use {', '.join(own)}")
        one["allowed"] = sorted({*one.get("allowed", []), *own})
        return {body["who"]: one["allowed"]}
    if what == ("POST", "/staff") and who == "hana":
        staff(who)
        if body["who"] == who:
            refuse(who, "nobody changes their own entry")
        one = state["staff"].setdefault(body["who"], {"role": "", "checks": None, "signed": None, "began": stamp()[:10]})
        if "last day" in body and one.get("closed"):
            raise No(409, "that account is closed already")
        records.line(who, "staff", about=body["who"], change=", ".join(k for k in ("role", "checks", "last day") if body.get(k)))
        one.update({k: body[k] for k in ("role", "checks", "last day") if body.get(k)}, **({"allowed": []} if body.get("role") else {}))
        return {body["who"]: one}
    if what == ("POST", "/sign"):   # everybody for themselves
        one = state["staff"].get(who) or refuse(who, "you aren't on the staff list")
        one["signed"] = stamp()[:10]
        records.line(who, "staff", about=who, change="signed the notice")
        return {"signed": one["signed"]}
    if what in (("POST", "/suspend"), ("POST", "/restore")) and who == CASES:
        one = state["staff"].get(body["who"]) or none("nobody with that name is on the staff list")
        if call.path == "/suspend":
            one.update(suspended=body["case"], contact=body["contact"])
        else:
            one.pop("suspended", None)
        return {body["who"]: "suspended" if one.get("suspended") else "at work"}
    if what == ("POST", "/shut"):   # the last day: the account, and each secret that this person knew
        if who != "mei":
            refuse(who, "the administrator closes the accounts of a leaver")
        staff(who)
        one = state["staff"].get(body["who"]) or none("nobody with that name is on the staff list")
        if not one.get("last day"):
            raise No(409, "HR hasn't written down a last day for this person")
        if one["last day"] > stamp()[:10]:
            raise No(409, f"the last day is {one['last day']}. Two people can end the access before that, in a case")
        one["closed"] = stamp()
        state["secrets"]["partner transfer"] += 1
        records.line(who, "staff", about=body["who"], change="closed the account, and changed the secret for the partner transfer")
        return {"closed": body["who"], "at": one["closed"], "secret for the partner transfer": f"version {state['secrets']['partner transfer']}"}
    raise No(404, "there is nothing here for you")


print("data is ready", flush=True)
serve(answer)
