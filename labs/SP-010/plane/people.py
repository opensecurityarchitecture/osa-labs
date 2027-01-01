"""
The people service. It turns the HR records into accounts, roles and sign-in methods, and it's the only program that may. People ask it for more access, owners
approve that and review it, and the service desk starts a replacement here when somebody has lost their keys.
"""

import json
import re
import secrets
import threading
import time
from pathlib import Path

import app
from common import No, keep, keep_fresh, note, program_call, serve, stamp
from keycloak import BASE, REALM, Client, Refused

COMPANY, BOOK, LOG, ALERTS = json.loads(Path("/company.json").read_text()), Path("/state/people.json"), "/evidence/people.jsonl", "/evidence/alerts.jsonl"
LATE, REST = 10, 5   # seconds. After the first, an account that should be closed raises an alert. For the second, an application that didn't answer isn't asked again
ROLES, URN, SCIM = COMPANY["roles"], "urn:osa:params:scim:schemas:extension:lab:1.0:User", f"{BASE}/realms/{REALM}/scim/v2"
APPS = {name: sorted({r for may in rules.values() for r in may}) for name, rules in json.loads(Path("/apps.json").read_text()).items()}
me, busy = Client("people-service", key="/keys/key.pem"), threading.RLock()
# A service that was rebuilt starts empty, and its record doesn't. The numbers of the requests go on from there, so that one number never names two approvals
last = max(map(int, re.findall(r'"event": "access asked for", "id": (\d+)', Path(LOG).read_text() if Path(LOG).exists() else "")), default=0)
book = json.loads(BOOK.read_text()) if BOOK.exists() else {"records": {}, "requests": [], "grants": [], "resets": {}, "codes": {}, "reviews": {}}
book.setdefault("leaving", {})   # accounts that are closing, since when, and which applications haven't confirmed it
book.setdefault("owed", {})   # changes that aren't complete, and whether a first code is among them. The daily round finishes what something cut off


class Away(OSError):
    """Some applications didn't answer. Everybody else's change goes on, and this one stays open."""

    def __init__(self, names, asked=True):
        super().__init__("no answer from " + " and ".join(names))
        self.names, self.asked = names, asked


silent = {}   # the applications that didn't answer, and when


def at_app(name, path, method="GET", body=None):
    """A call to one application. One that is away gets a few seconds and then a rest, since everybody's changes wait for this program."""
    if time.time() - silent.get(name, 0) < REST:
        raise Away([name], asked=False)
    try:
        got = program_call(f"https://{name}.osa.test:8443{path}", method, body, {"Content-Type": "application/scim+json"}, wait=4)
    except OSError as error:
        silent[name] = time.time()
        raise Away([name]) from error
    silent.pop(name, None)
    return got


def scim(path, method="GET", body=None):
    return me.ask(SCIM + path, method, body, kind="application/scim+json")


def patch(path, *operations):
    return scim(path, "PATCH", {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [dict(zip(("op", "path", "value"), o)) for o in operations]})


def account(who):
    got = me.admin(f"/users?exact=true&username={who}")
    return got[0]["id"] if got else None


def group(name):
    return next(g["id"] for g in me.admin(f"/groups?exact=true&search={name}") if g["name"] == name)


def roles(who):
    return sorted(g["name"] for g in me.admin(f"/users/{account(who)}/groups"))


def by_hand(names):
    """An administrator's role comes from the setup, whose key the custodians hold. The sign-in service gives this program no say over it either."""
    return {n for n in names if ROLES[n].get("from")}


def phone(who, text):
    """The number in the HR record. In the lab it's a file, which only that person's desk can read."""
    folder = Path("/phones") / who
    folder.mkdir(mode=0o700, exist_ok=True)
    with open(folder / "messages", "a") as file:
        file.write(f"{stamp()} {text}\n")


def code(who, first=False):
    """A code that works once, and only for making new sign-in methods. After a reset it lasts a quarter of an hour, and for somebody new a week."""
    lasts, says = (604800, "in your first week") if first else (900, "for 15 minutes")
    ident, new = account(who), secrets.token_hex(6)
    me.admin(f"/users/{ident}/reset-password", "PUT", {"type": "password", "temporary": False, "value": new})
    me.admin(f"/users/{ident}", "PUT", {**me.admin(f"/users/{ident}"), "requiredActions": ["webauthn-register-passwordless", "webauthn-register"]})
    book["codes"][who] = time.time() + lasts
    phone(who, f"your code is {new}. It works once, {says}: office enrol {new}")


def drop(who, *kinds):
    ident = account(who)
    for held in me.admin(f"/users/{ident}/credentials"):
        if held["type"] in kinds:
            me.admin(f"/users/{ident}/credentials/{held['id']}", "DELETE")


def has_keys(who):
    return {"webauthn", "webauthn-passwordless"} <= {c["type"] for c in me.admin(f"/users/{account(who)}/credentials")}


def enrolled(who):
    """The passkeys are there, so the code goes."""
    with busy:
        drop(who, "password")
        book["codes"].pop(who, None)
        note(LOG, event="sign-in methods made", who=who)
        keep(BOOK, book)


def sign_out(who):
    """Two ways, because one can fail without a word. When a sign-in code is used a second time, the sign-in service takes that application out of the person's
    session, and from then on it doesn't tell the application of a sign-out. So this program tells each application as well, also when the first way fails."""
    late = None
    try:
        me.admin(f"/users/{account(who)}/logout", "POST")
    except OSError as error:   # the sign-in service waits for an application that doesn't answer
        late = error
    app.end(who)
    for name in ("hr", "leave", "expenses"):
        try:
            at_app(name, "/forget", "POST", {"who": who})
        except (No, OSError) as error:
            if getattr(error, "asked", True):
                note(LOG, event="an application didn't hear of a sign-out", who=who, app=name, why=str(error)[:120])
    if late:
        raise Away(["sign-in"]) from late


def in_apps(who, now):
    """The applications that keep accounts of their own hear of it by SCIM as well. Each hears of it, whether or not another one is away."""
    away = []
    for name in ("leave", "expenses"):
        try:
            there = {a["userName"]: a["active"] for a in at_app(name, "/scim/v2/Users")["Resources"]}
            wanted = bool(set(now) & set(APPS[name]))
            if there.get(who, False) != wanted:
                if who in there:
                    at_app(name, f"/scim/v2/Users/{who}", "PATCH", {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "path": "active", "value": wanted}]})
                else:
                    at_app(name, "/scim/v2/Users", "POST", {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": who, "active": wanted})
        except Away:
            away.append(name)
    if away:
        raise Away(away)


def owe(who, code=False):
    """A change begins. It stays in the book until every step is done."""
    one = book["owed"].setdefault(who, {"code": False, "tries": 0})
    one["code"] |= code
    keep(BOOK, book)
    return one


def give(who, wanted, why):
    """The old roles go first, then every session, and only then do the new ones come. An application may be away for a moment, so a later try goes on from
    here: every application hears of it, and somebody new gets the code."""
    change = owe(who)
    change["tries"] += 1
    again = change["tries"] > 1
    ident, now = account(who), roles(who)
    old, new = sorted(set(now) - set(wanted)), sorted(set(wanted) - set(now))
    for name in by_hand(old + new):
        (old if name in old else new).remove(name)
        note(LOG, event="an administrator's role waits for the setup", who=who, role=name, to="end" if name in now else "begin", why=why)
    for name in old:
        patch(f"/Groups/{group(name)}", ("remove", f'members[value eq "{ident}"]'))
        note(LOG, event="role taken away", who=who, role=name, why=why)
    if old or again and not change["code"]:
        sign_out(who)
    for name in new:
        patch(f"/Groups/{group(name)}", ("add", "members", [{"value": ident}]))
        note(LOG, event="role given", who=who, role=name, why=why)
    in_apps(who, wanted)
    if change["code"] and not has_keys(who):   # after a restore of the directory, somebody can have their keys back already
        code(who, first=True)
    if again:
        note(LOG, event="finished what was cut off", who=who, why=why)
    del book["owed"][who]
    keep(BOOK, book)


def due(who):
    """What somebody should have today: the roles of their job, and what was approved and hasn't run out."""
    record = book["records"][who]
    return sorted(set(COMPANY["jobs"].get(record["job"], COMPANY["jobs"][""])) | {g["role"] for g in book["grants"] if g["who"] == who and g["until"] > time.time()})


def heard(call):
    """A change in the HR records."""
    record = call.body
    who, kind = record["who"], COMPANY["kinds"].get(record["kind"])
    if kind is None or record["kind"] in ("partner", "workload"):
        raise No(400, "the HR records have staff, contractors and customers")
    with busy:
        before = book["records"].get(who)
        book["records"][who] = record
        if before and before["job"] != record["job"]:
            book["grants"] = [g for g in book["grants"] if g["who"] != who]   # what was approved for the old job ends with it
        note(LOG, event="HR record", who=who, job=record["job"], by=record.get("by", "the first records"), end=record.get("end"))
        keep(BOOK, book)
        try:
            bring_up_to_date(who)
        except Away as away:   # the record is in the book, and the daily round goes on until each application has confirmed
            return {"heard": who, "waits for": away.names}
        finally:
            keep(BOOK, book)
    return {"heard": who}


def bring_up_to_date(who):
    record, today, ident = book["records"][who], stamp()[:10], account(who)
    if record.get("end") and record["end"] <= today:
        return close(who, "the contract ended") if ident and not record.get("closed") else None
    book["leaving"].pop(who, None)   # somebody who came back before the old account was closed everywhere
    if record["start"] > today:
        return None   # the account comes on the first day
    first = not ident or not me.admin(f"/users/{ident}")["enabled"]
    if first:
        owe(who, code=True)
    if not ident:
        name, family = (record["name"].split(" ", 1) + [""])[:2]
        kind = COMPANY["kinds"][record["kind"]]
        scim("/Users", "POST", {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User", URN], "userName": who, "active": True, "name": {"givenName": name, "familyName": family or "Lab"},
                                "emails": [{"value": f"{who}@{'customers.example' if record['kind'] == 'customer' else 'osa.test'}", "primary": True}],
                                URN: {"kind": record["kind"], "source": kind["source"], "owner": record["manager"], "basis": kind["basis"]}})
        note(LOG, event="account made", who=who, kind=record["kind"], source=kind["source"])
    elif first:
        patch(f"/Users/{ident}", ("replace", "active", True))
        note(LOG, event="account open again", who=who, kind=record["kind"])
    if first or who in book["owed"] or (apart := set(roles(who)) ^ set(due(who))) - by_hand(apart):
        give(who, due(who), "the job: " + record["job"])
    record["begun"] = True
    return None


def close(who, why):
    """The sign-in service comes first, then everything that this program holds itself, and the applications last. One that is away holds up its own account and nothing else.
    The change stays open until every application has confirmed, and somebody hears of it when that takes too long."""
    begun, ident = time.time(), account(who)
    leaving = book["leaving"].setdefault(who, {"since": begun, "told": False})
    away = []
    patch(f"/Users/{ident}", ("replace", "active", False))
    try:
        sign_out(who)
    except Away as late:
        away += late.names
    book["grants"] = [g for g in book["grants"] if g["who"] != who]
    for name in set(roles(who)) - by_hand(roles(who)):   # a closed account has no use for the rest
        patch(f"/Groups/{group(name)}", ("remove", f'members[value eq "{ident}"]'))
    drop(who, "password", "webauthn", "webauthn-passwordless")
    try:
        in_apps(who, [])
    except Away as late:
        away += late.names
    if away:
        leaving["waits for"] = away
        if not leaving["told"] and time.time() - leaving["since"] > LATE:
            leaving["told"] = True
            note(ALERTS, alert="an account that should be closed is still open", who=who, at=away, since=stamp(leaving["since"]), case="omar")
        raise Away(away)
    del book["leaving"][who]
    book["records"][who]["closed"] = stamp()
    book["owed"].pop(who, None)
    note(LOG, event="account closed", who=who, why=why, seconds=round(time.time() - leaving["since"], 1))


def ask(call, who):
    global last
    role, why, days = call.body["role"], call.body.get("why", ""), int(call.body.get("days", 30))
    if role not in ROLES or role in ("staff", "customer") or by_hand([role]):
        raise No(404, "ask for one of: " + ", ".join(r for r in ROLES if r not in ("staff", "customer") and not by_hand([r])))
    if len(why) < 8 or not 1 <= days <= 90:
        raise No(400, "say why you need it, and for how many days: 1 to 90")
    with busy:
        clash(who, role)
        last += 1
        book["requests"].append({"id": last, "who": who, "role": role, "why": why, "days": days, "status": "waiting", "asks": ROLES[role]["owner"], "at": stamp()})
        note(LOG, event="access asked for", **{k: book["requests"][-1][k] for k in ("id", "who", "role", "why", "days")})
        keep(BOOK, book)
        return book["requests"][-1]


def clash(who, role):
    have = set(roles(who)) | {r["role"] for r in book["requests"] if r["who"] == who and r["status"] == "waiting"}
    for one, other, why in COMPANY["conflicts"]:
        if role in (one, other) and have & {one, other} - {role}:
            note(LOG, event="access refused", who=who, role=role, why=f"{one} and {other}: {why}")
            raise No(403, f"{one} and {other} may not come together: {why}")


def approve(call, who):
    with busy:
        waiting = [r for r in book["requests"] if r["status"] == "waiting" and str(call.body["id"]) in (str(r["id"]), "last")]
        if not waiting:
            raise No(404, "no such request waits")
        request = waiting[-1]
        if who != request["asks"] or who == request["who"]:
            raise No(403, f"{request['asks']} owns {request['role']} and approves it")
        request["status"] = "refused"
        others = [r for r in waiting if r is not request]
        clash(request["who"], request["role"])
        request.update(status="approved", by=who, until=time.time() + request["days"] * 86400)
        book["grants"].append({k: request[k] for k in ("who", "role", "until", "why")} | {"by": who})
        give(request["who"], due(request["who"]), f"request {request['id']}, approved by {who}")
        keep(BOOK, book)
        return {**request, "until": stamp(request["until"]), "still waiting": len(others)}


def reset(call, by):
    who = call.body["who"]
    if who not in book["records"] or book["records"][who].get("closed"):
        raise No(404, f"there is no open account for {who}")
    if call.body.get("number"):
        note(LOG, event="reset refused", who=who, by=by, why="another number was asked for")
        raise No(403, "the code goes to the number in the HR record. HR changes that number, in person")
    with busy:
        book["resets"][who] = {"by": by, "at": time.time()}
        manager = book["records"][who]["manager"]
        phone(manager, f"{by} at the service desk asks: did {who} lose their keys? If they told you so themselves: office confirm {who}")
        note(LOG, event="reset asked for", who=who, by=by, manager=manager)
        keep(BOOK, book)
    return {"waits for": manager, "then": f"a code goes to the registered number of {who}"}


def confirm(call, by):
    who = call.body["who"]
    with busy:
        case = book["resets"].get(who)
        if not case or time.time() - case["at"] > 3600:
            raise No(404, f"the service desk has no open case for {who}")
        if by != book["records"][who]["manager"] or by == case["by"]:
            raise No(403, f"{book['records'][who]['manager']} is the manager of {who}, and confirms it")
        del book["resets"][who]
        drop(who, "webauthn", "webauthn-passwordless", "password")   # whoever has the lost keys can do nothing with them now
        sign_out(who)
        code(who)
        note(LOG, event="sign-in methods replaced", who=who, desk=case["by"], confirmed=by)
        keep(BOOK, book)
    return {"done": f"the old keys of {who} no longer work, and a code went to the registered number"}


def used():
    """When each person last used each role, from the applications' own records."""
    last = {}
    for name in APPS:
        rules, file = json.loads(Path("/apps.json").read_text())[name], Path(f"/evidence/{name}.jsonl")
        for line in file.read_text().splitlines() if file.exists() else ():
            entry = json.loads(line)
            if entry.get("answer") == "yes":
                for role in set(rules.get(entry["asked"], ())) & set(entry["roles"]):
                    last[entry["who"], role] = entry["time"]
    return last


def review(call, who):
    """Who may do what in one application, with the rights that nobody used at the top."""
    name, last = call.query.get("app", "expenses"), used()
    rows = [{"who": m["username"], "role": role, "last used": last.get((m["username"], role), "never")} for role in APPS[name] if role != "staff"
            for m in me.admin(f"/groups/{group(role)}/members")]
    return {"app": name, "last review": book["reviews"].get(name, "never"), "rights": sorted(rows, key=lambda r: (r["last used"] != "never", r["last used"]))}


def remove(call, by):
    who, role = call.body["who"], call.body["role"]
    if ROLES[role]["owner"] != by:
        raise No(403, f"{ROLES[role]['owner']} owns {role}")
    with busy:
        book["grants"] = [g for g in book["grants"] if (g["who"], g["role"]) != (who, role)]
        if role in due(who):
            raise No(409, f"{role} comes with the job of {who}. HR changes the job")
        give(who, due(who), f"removed in a review by {by}")
        keep(BOOK, book)
    return {"removed": role, "from": who}


def reviewed(call, by):
    with busy:
        book["reviews"][call.body["app"]] = f"{stamp()} by {by}"
        keep(BOOK, book)
    note(LOG, event="review done", app=call.body["app"], by=by)
    return {"reviewed": call.body["app"], "next": "within three months"}


def register(call, who):
    """Every identity there is, of every kind, with where it comes from and who answers for it. `who` asks for one of them, and says how far the closing of an account is."""
    if one := call.query.get("who"):
        record = book["records"].get(one)
        if not record:
            raise No(404, f"there is no record of {one}")
        waits = book["leaving"].get(one, {}).get("waits for", []) if not record.get("closed") else []
        return {"who": one, "job": record["job"], "manager": record["manager"], "end": record.get("end"), "ended": record.get("ended"), "closed": record.get("closed"), "waits for": waits}
    said = [{"who": u["username"], "on": u["enabled"], **{k: u.get("attributes", {}).get(k, ["nothing"])[0] for k in ("kind", "source", "owner", "basis")}} for u in me.admin("/users?max=500&briefRepresentation=false")]
    kind = COMPANY["kinds"]["workload"]
    for file in sorted(Path("/registers").glob("*.json")):
        said += [{"who": name, "on": True, "kind": "workload", "source": kind["source"], "owner": w["owner"], "basis": kind["basis"]} for name, w in json.loads(file.read_text()).items()]
    return {"identities": said}


def in_turn(who):
    """One person's change that has to wait doesn't hold up the next person's."""
    try:
        bring_up_to_date(who)
    except (No, OSError, Refused) as error:
        print(who, "waits:", type(error).__name__, error, flush=True)


def daily():
    """First days, last days, and rights and codes that run out. In the lab the day comes round every three seconds."""
    while True:
        time.sleep(3)
        try:
            with busy:
                for who in [w for w, until in book["codes"].items() if until < time.time()]:
                    drop(who, "password")
                    del book["codes"][who]
                for who in [w for w in book["codes"] if book["records"].get(w, {}).get("kind") == "customer"]:   # a customer's phone reaches the sign-in service alone, so nobody tells this program
                    if has_keys(who):
                        drop(who, "password")
                        del book["codes"][who]
                        note(LOG, event="sign-in methods made", who=who)
                for who in {g["who"] for g in book["grants"] if g["until"] <= time.time()}:
                    book["grants"] = [g for g in book["grants"] if g["until"] > time.time()]
                    give(who, due(who), "the time that was approved is over")
                for who, record in list(book["records"].items()):
                    if (record.get("end", "9") <= stamp()[:10] and not record.get("closed")) or (record["start"] <= stamp()[:10] and not record.get("closed") and not record.get("begun")):   # also when this program was off on the first day
                        in_turn(who)
                for who in list(book["owed"]):
                    in_turn(who)
                keep(BOOK, book)
        except Exception as error:   # whatever it is, the next round comes
            print("daily round:", type(error).__name__, error, flush=True)


def spare(call):
    """The spare key gets a passkey too, so that it opens the door by itself when the device is gone."""
    return app.to_sign_in(call, to="/welcome", kc_action="webauthn-register-passwordless")


def answer(call):
    if (call.method, call.path) == ("GET", "/enrol"):
        return app.to_sign_in(call, client="enrol", to="/welcome")
    if (call.method, call.path) == ("GET", "/welcome"):
        return {"welcome": "your key is made"}
    if (call.method, call.path) == ("GET", "/spare"):
        return spare(call)
    try:
        return app.answer(call)
    except Refused as error:
        print("the sign-in service:", error, flush=True)
        raise No(502, "the sign-in service didn't do that: " + error.text[:200]) from None


app.FROM_PROGRAMS["POST /events"] = ("hr", heard)
app.SIGNED_IN["enrol"] = enrolled
app.WORK |= {
    "GET /": lambda call, who: {"you": who, "roles": roles(who), "until": {g["role"]: stamp(g["until"]) for g in book["grants"] if g["who"] == who}},
    "GET /requests": lambda call, who: {"requests": [r for r in book["requests"] if who in (r["who"], r["asks"])]},
    "POST /ask": ask, "POST /approve": approve, "POST /reset": reset, "POST /confirm": confirm, "GET /review": review, "POST /remove": remove, "POST /reviewed": reviewed, "GET /register": register,
}

if __name__ == "__main__":
    keep_fresh()
    threading.Thread(target=daily, daemon=True).start()
    print("people is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None, forms=True)
