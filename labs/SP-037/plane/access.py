"""
The request service. An administrator asks for one system, for set hours, with an open ticket. The system's owner approves, and two people do at tier 0.
It then has the key service sign a certificate for that task alone. It holds no key and no password itself, and it never opens a session: the broker does.
"""

import json
import os
import re
import threading
import time
from pathlib import Path

from calls import KEYS, ask
from common import No, keep_fresh, note, serve, stamp

POLICY, STATE = json.loads(Path("/policy.json").read_text()), Path("/state/state.json")
RECORD, ALERTS = "/evidence/requests.jsonl", "/evidence/alerts.jsonl"
SYSTEMS, LOCK = POLICY["systems"], threading.RLock()
AREA = os.environ["ADMIN_ZONE"]  # the administrators' workstations stand in this zone. Its address does the work of a device certificate here
# A service that was rebuilt from its code starts empty, and its record doesn't. The numbers go on from there, so that one number never names two approvals
last = max(map(int, re.findall(r'"request": (\d+)', Path(RECORD).read_text() if Path(RECORD).exists() else "")), default=0)
state = json.loads(STATE.read_text()) if STATE.exists() else {"requests": [], "locked": {}, "owners": {name: s["owners"] for name, s in SYSTEMS.items()}, "suppliers": {}, "found": {}}


def save():
    STATE.with_suffix(".new").write_text(json.dumps(state, indent=1))
    STATE.with_suffix(".new").replace(STATE)


def refuse(why, code=403, alert=None, **more):
    note(RECORD, refused=why, **more)
    if alert:
        note(ALERTS, alert=alert, why=why, **more)
    raise No(code, why)


def signed(tier, public_key, principal, key_id, seconds, role="session"):
    """The key service signs. A certificate for tier 0 comes from another authority than one for tier 1, and each system trusts one of them."""
    token = ask(KEYS + "access/auth/cert/login", {"name": "access"})["auth"]["client_token"]
    return ask(f"{KEYS}access/ssh-{tier}/sign/{role}", {"public_key": public_key, "valid_principals": principal, "key_id": key_id, "ttl": f"{max(int(seconds), 1)}s", "cert_type": "user"},
               {"X-Vault-Token": token})["data"]["signed_key"].strip()


def by_id(number):
    found = next((r for r in state["requests"] if r["id"] == int(number)), None)
    return found or refuse(f"there is no request {number}", 404)


def is_open(r):
    return r["status"] == "open" and time.time() < r["until"] and r["who"] not in state["locked"]


def grant(r):
    r.update(status="open", until=time.time() + r["hours"] * 3600)
    note(RECORD, request=r["id"], opened=r["system"], who=r["who"], ticket=r["ticket"], approved_by=r["approvals"], until=stamp(r["until"]))


def request(person, address, body):
    """Request access for one task"""
    system, ticket, hours = body["system"], str(body["ticket"]), float(body.get("hours", 1))
    about = {"who": person, "system": system, "ticket": ticket}
    if person not in POLICY["administrators"]:
        refuse(f"{person} isn't an administrator", **about)
    if not address.startswith(AREA):
        refuse("ask from your administrator's workstation. This computer isn't one", **about)
    if person in state["locked"]:
        refuse(f"the account is locked: {state['locked'][person]}", **about)
    since = time.time() - POLICY["too_many"]["minutes"] * 60
    if sum(r["who"] == person and r["asked"] > since for r in state["requests"]) >= POLICY["too_many"]["requests"] - 1:
        state["locked"][person] = f"{POLICY['too_many']['requests']} requests in {POLICY['too_many']['minutes']} minutes"
        for r in state["requests"]:
            if r["who"] == person and r["status"] in ("open", "waiting"):
                r["status"] = "ended"
        save()
        refuse(f"{state['locked'][person]}. Access stops until security operations have called you", alert="bulk requests", **about)
    if system not in SYSTEMS:
        refuse(f"there is no system {system}", 404, **about)
    if not POLICY["tickets"].get(ticket, {}).get("open"):
        refuse(f"ticket {ticket} isn't open", **about)
    tier, most = SYSTEMS[system]["tier"], POLICY["hours"][str(SYSTEMS[system]["tier"])]
    if not 0 < hours <= most:
        refuse(f"at tier {tier} the most is {most} hours", **about)
    r = add(person, system, ticket, hours, tier)
    if POLICY["tickets"][ticket].get("routine") == system:
        r["approvals"] = ["a listed routine task"]
        grant(r)
    save()
    return {"request": r["id"], "status": r["status"], "needs": 0 if r["status"] == "open" else POLICY["approvals"][str(tier)], "owners": state["owners"][system]}


def add(person, system, ticket, hours, tier, **more):
    global last
    last += 1
    r = {"id": last, "who": person, "system": system, "tier": tier, "ticket": ticket, "hours": hours, "asked": time.time(), "status": "waiting", "approvals": [], "until": 0, **more}
    state["requests"].append(r)
    note(RECORD, request=r["id"], asked=system, who=person, ticket=ticket, hours=hours, **more)
    return r


def approve(person, _, body):
    """Approve the request"""
    r = by_id(body["request"])
    about = {"request": r["id"], "who": person, "system": r["system"]}
    if r["status"] != "waiting":
        refuse(f"request {r['id']} isn't waiting", 409, **about)
    if person == r["who"]:
        refuse("nobody approves their own request", **about)
    if person not in state["owners"][r["system"]]:
        refuse(f"{person} doesn't answer for {r['system']}", **about)
    if person in r["approvals"]:
        refuse("you have approved it already. It takes a second person", 409, **about)
    r["approvals"].append(person)
    note(RECORD, request=r["id"], approved_by=person)
    missing = POLICY["approvals"][str(r["tier"])] - len(r["approvals"])
    if missing <= 0:
        if new := r.get("new_owner"):
            state["owners"][r["system"]].append(new)
            r["status"] = "done"
        else:
            grant(r)
    save()
    return {"request": r["id"], "status": r["status"], "missing": max(missing, 0)}


def owner(person, _, body):
    """An approver is added the way tier 0 access is given: two people who hold that role already say yes."""
    system, new = body["system"], body["who"]
    note(ALERTS, alert="a change of approvers was asked for", who=person, system=system, new=new)
    r = add(person, system, "-", 0, 0, new_owner=new)
    save()
    return {"request": r["id"], "status": "waiting", "missing": 2}


def enter(person, _, body):
    """A certificate for the broker, for one granted request. The broker's own certificate for the system never comes this way."""
    r = next((r for r in reversed(state["requests"]) if r["who"] == person and r["system"] == body["system"] and is_open(r)), None)
    if not r:
        refuse(f"you have no open access to {body['system']}", who=person, system=body["system"])
    return {"request": r["id"], "until": r["until"], "certificate": signed("broker", body["public_key"], "open", f"request {r['id']} {person} ticket {r['ticket']}", r["until"] - time.time())}


def invite(person, _, body):
    """Admit a supplier for one case"""
    system, ticket, hours = body["system"], str(body["ticket"]), float(body.get("hours", 1))
    if person not in POLICY["may_invite"] or system not in SYSTEMS or SYSTEMS[system]["tier"] == 0:
        refuse(f"{person} can't open {system} for a supplier", who=person, system=system)
    if not POLICY["tickets"].get(ticket, {}).get("open") or not 0 < hours <= POLICY["hours"][str(SYSTEMS[system]["tier"])]:
        refuse("that needs an open ticket and hours within the limit", who=person, system=system)
    r = add(body["who"], system, ticket, hours, SYSTEMS[system]["tier"], supplier=True)
    r["approvals"] = [person]
    grant(r)
    save()
    return {"request": r["id"], "status": "open"}


def end(person, _, body):
    """End a suspicious session"""
    if person != "omar":
        refuse("security operations end sessions", who=person)
    account = body["who"]
    for r in state["requests"]:
        if r["who"] == account and r["status"] in ("open", "waiting"):
            r["status"] = "ended"
    state["locked"][account] = "ended by security operations"
    save()
    note(ALERTS, alert="an account was locked", who=account, by=person)
    return {"locked": account}


def unlock(person, _, body):
    if person != "noor":  # another person than the one who locks
        refuse("the security architect opens a locked account again", who=person)
    state["locked"].pop(body["who"], None)
    for r in state["requests"]:  # what was asked before it was locked no longer counts against the limit
        if r["who"] == body["who"]:
            r["asked"] = 0
    save()
    note(RECORD, unlocked=body["who"], by=person)
    return {"unlocked": body["who"]}


def listing(person, *_):
    keep = ("id", "who", "system", "tier", "ticket", "status", "approvals", "until", "new_owner")
    return {"requests": [{k: r[k] for k in keep if k in r} | {"status": "ended" if r["status"] == "open" and not is_open(r) else r["status"]} for r in state["requests"]][-30:], "locked": state["locked"],
            "admins": state["found"], "owners": state["owners"]}


# What the broker asks, and nobody else
def session(_, body):
    r = by_id(body["request"])
    if not is_open(r):
        refuse(f"request {r['id']} isn't open any more", who=r["who"], system=r["system"])
    system = SYSTEMS[r["system"]]
    key_id = f"{r['who']} request {r['id']} ticket {r['ticket']}"
    return {"who": r["who"], "system": r["system"], "ticket": r["ticket"], "approvals": r["approvals"], "host": system["host"], "until": r["until"],
            "certificate": signed(f"tier-{system['tier']}", body["public_key"], r["system"], key_id, min(300, r["until"] - time.time()))}


def still(_, body):
    r = by_id(body["request"])
    return {"open": is_open(r), "why": state["locked"].get(r["who"]) or ("its time is over" if r["status"] == "open" else r["status"])}


def supplier(_, body):
    """Which open case, if any, belongs to the key that a supplier shows."""
    name = next((n for n, key in SUPPLIERS.items() if key.split()[:2] == body["key"].split()[:2]), None)
    r = next((r for r in reversed(state["requests"]) if name and r["who"] == name and r.get("supplier") and is_open(r)), None)
    if not r:
        note(RECORD, refused="no open case for this supplier", who=name or "an unknown key")
    return {"request": r["id"] if r else None}


def scan(_, body):
    """A certificate that can do one thing on one system: list its administrators, and take one off the list."""
    system = SYSTEMS[body["system"]]
    return {"host": system["host"], "certificate": signed(f"tier-{system['tier']}", body["public_key"], f"scan-{body['system']}", "daily scan", 60, "scan")}


def found(_, body):
    """Review access: whoever is an administrator on a system and not on the list comes off it."""
    system, there = body["system"], body["admins"]
    extra = sorted(set(there) - set(SYSTEMS[system]["admins"]))
    state["found"][system] = {"admins": there, "at": stamp()}
    save()
    for name in extra:
        note(ALERTS, alert="an administrator who isn't on the list", system=system, account=name, done="the scan took its administrator rights away. The account itself is still on the system")
    return {"remove": extra}


def alert(_, body):
    note(ALERTS, **body)
    return {}


PEOPLE = {"/request": request, "/approve": approve, "/owner": owner, "/enter": enter, "/invite": invite, "/end": end, "/unlock": unlock, "/list": listing}
BROKER = {"/session": session, "/still": still, "/supplier": supplier, "/scan": scan, "/found": found, "/alert": alert}
SUPPLIERS = {p.stem: p.read_text() for p in Path("/suppliers").glob("*.pub")}


def answer(call):
    with LOCK:
        if call.program == "broker" and call.path in BROKER:
            return BROKER[call.path](call.program, call.body)
        if call.person and call.path in PEOPLE:
            return PEOPLE[call.path](call.person, call.address, call.body)
    refuse("this isn't for you", who=call.program or call.name, path=call.path)


if __name__ == "__main__":
    keep_fresh()
    print("the request service is ready", flush=True)
    serve(answer)
