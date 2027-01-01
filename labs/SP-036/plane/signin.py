"""A sign-in service. The lab runs it twice, with different keys, people and rules: one for the company, and one for the response team, which has nothing in common with the first.

The company's takes a name and a password. Each pass is asked about again when somebody uses it, so a reset ends the passes from before.
The team's takes a key that the team handed out beforehand. Its pass names a role and the cases, and lasts one hour. Whoever takes orders checks the signature alone, without asking here.
"""

import json
import os
import secrets
import threading
import time
from pathlib import Path

from common import No, keep, note, serve, stamp, still_connected
from passes import make_pass, read_pass

TEAM, KEY, PUB, STATE = os.environ["SCOPE"] == "response", "/keys/sign.pem", "/lab/sign.pub" if os.environ["SCOPE"] == "response" else "/lab/company-sign.pub", Path("/state/people.json")
turn = threading.RLock()
PLAN = json.loads(Path("/plan.json").read_text()) if TEAM else {}
people = json.loads(STATE.read_text()) if STATE.exists() else {n: {"role": p["does"], "cases": "all"} for n, p in PLAN["people"].items()} if TEAM else \
    {n: {"role": r, "epoch": 1} for n, r in (("ana", "staff"), ("ines", "staff"), ("mei", "administrator"), ("nils", "administrator"), ("dispatch", "program"))}


def refuse(code, why, who):
    note("/evidence/sign-ins.jsonl", refused=why, who=who)
    if TEAM:
        note("/evidence/alerts.jsonl", alert="somebody was refused at the response team's sign-in", to="omar", who=who, why=why)
    raise No(code, why)


def team(call):
    if (call.method, call.path) == ("POST", "/pass"):
        who, about = call.person, people.get(call.person)
        if not about:
            refuse(403, "nobody has admitted this person to the response team", who)
        if about.get("until", time.time() + 1) < time.time():
            refuse(403, "this guest's time is over", who)
        note("/evidence/sign-ins.jsonl", who=who, role=about["role"], cases=about["cases"])
        return {"pass": make_pass(KEY, who=who, role=about["role"], cases=about["cases"], ends=min(time.time() + 3600, about.get("until", 1e12)))}
    says = read_pass(call.token, PUB)
    if (call.method, call.path) == ("GET", "/people"):
        return {n: {**p, **({"until": stamp(p["until"])} if "until" in p else {})} for n, p in people.items()}
    if (call.method, call.path) == ("POST", "/guests"):
        if says["role"] not in PLAN["may"]["admit a guest"]:
            refuse(403, "the commander admits a guest", says["who"])
        who, hours = call.body["who"], float(call.body["hours"])
        if who in PLAN["people"]:
            raise No(400, "that is somebody of the team")
        people[who] = {"role": "guest", "cases": [int(call.body["case"])], "until": time.time() + hours * 3600, "admitted by": says["who"]}
        note("/evidence/sign-ins.jsonl", admitted=who, by=says["who"], case=int(call.body["case"]), until=stamp(people[who]["until"]))
        return people[who]
    raise No(404, "there is nothing here")


def company(call):
    word = Path("/secrets") / call.body.get("who", "-").replace("/", "-")
    if (call.method, call.path) == ("POST", "/pass"):
        who = call.body["who"]
        if who not in people or not word.exists() or not secrets.compare_digest(word.read_text().strip(), call.body["password"]):
            refuse(401, "that isn't this person's password", who)
        return {"pass": make_pass(KEY, who=who, role=people[who]["role"], epoch=people[who]["epoch"], ends=time.time() + 8 * 3600)}
    says = read_pass(call.token, PUB)
    if says["epoch"] != people[says["who"]]["epoch"]:
        raise No(401, "this pass is from before the reset")
    if (call.method, call.path) == ("GET", "/check"):
        return {"who": says["who"], "role": says["role"]}
    if (call.method, call.path) == ("POST", "/reset"):
        if says["role"] != "administrator":
            refuse(403, "an administrator replaces a secret", says["who"])
        who = call.body["who"]
        people[who]["epoch"] += 1
        word.write_text(secrets.token_urlsafe(18) + "\n")   # in place, since a desk and a program have this file open
        note("/evidence/sign-ins.jsonl", reset=who, by=says["who"])
        return {"reset": who, "the old password": "ended", "passes from before": "ended"}
    raise No(404, "there is nothing here")


def answer(call):
    with turn:
        said = (team if TEAM else company)(call)
        keep(STATE, people)
        return said


threading.Thread(target=still_connected, daemon=True).start()
print(f"{os.environ['SCOPE']}-signin is ready", flush=True)
serve(answer, callers="/lab/response.pem" if TEAM else "/lab/company.pem", known=TEAM)
