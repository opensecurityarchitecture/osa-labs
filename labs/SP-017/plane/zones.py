#!/usr/bin/env python3
"""The command at a desk of the network team. It signs in with that person's own certificate.

  zones plan                        each machine, its zone, its owner and the harm if it stops
  zones list                        each zone: whether its rules block or only log, and how many there are
  zones rules                       every approved rule, with its owner, its reason and the days it has left
  zones rule list                   the open proposals, and what the policy manager says about each
  zones rule propose IDEA | review N | approve N | merge N     a change to the rules, which a second person approves
  zones notices                     the rules of yours that end within a week
  zones flows [refused|allowed]     the last connections that the firewall saw
  zones unexplained                 connections in log-only mode that no rule names and nobody has asked about yet
  zones question FROM TO PORT 2027-01-31 who uses this         puts a question with a date to one of them
  zones alerts                      what security operations should look at
  zones alerts --wait "WORDS" [SECONDS] [SINCE]   wait for a new alert with those words, and fail without one
  zones live                        whether the firewall has what was approved
  zones again                       load the approved rules again
  zones rollback why                go back to the rules before, and open the pull request that says so in the repository
  zones isolate ZONE why | release ZONE                        cut a zone or one machine off, straight at the firewall
  zones load                        send the approved rules to the firewall yourself, when the policy manager can't
"""

import base64
import json
import os
import sys
import time
from pathlib import Path

from common import No, program_call
from rules import date

ME = ("/me.pem", "/me-key.pem")
POLICY, WALL, RECORDS = "https://policy.osa.test:8443", "https://zone-firewall.osa.test:8445", "https://flow-records.osa.test:8443"
SCAN = 8   # ports that one application may use on one server
REPO = "https://code.osa.test:8443/api/v1/repos/network/rules"


def ask(url, method="GET", body=None, headers=None):
    return program_call(url, method, body, headers, pair=ME)


def wait_for(read, words, seconds="120", since=""):
    """The first alert with those words from that time on, or else from now on."""
    since, until = since or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() + int(seconds)
    while time.time() < until:
        for found in read():
            if found.get("queued", found["time"]) >= since and words.lower() in json.dumps(found, ensure_ascii=False).lower():
                return found
        time.sleep(1)
    sys.exit(f"no alert with those words in {seconds} seconds")


def verdict(pull):
    said = ask(f"{REPO}/commits/{pull['head']['sha']}/status")
    return {"title": pull["title"], "by": pull["user"]["login"], "policy": [f"{s['status']}: {s['description']}" for s in said.get("statuses") or []]}


def rule(what="", which="", *_):
    if what == "list":
        return [{"pull request": pull["number"], **verdict(pull)} for pull in ask(f"{REPO}/pulls?state=open")]
    if what == "propose":
        idea, branch = json.loads((Path("/ideas") / f"{which}.json").read_text()), f"{which}-{os.urandom(3).hex()}"
        path = f"zones/{idea['zone']}.json"
        old = ask(f"{REPO}/contents/{path}")
        file = json.loads(base64.b64decode(old["content"]))
        gone = {r["id"] for r in idea.get("add", [])} | set(idea.get("remove", []))
        file["rules"] = [r for r in file["rules"] if r["id"] not in gone] + [{**r, **({"ends": date(r["ends"])} if "ends" in r else {})} for r in idea.get("add", [])]
        text = base64.b64encode((json.dumps(file, indent=2) + "\n").encode()).decode()
        ask(f"{REPO}/contents/{path}", "PUT", {"branch": "main", "new_branch": branch, "message": idea["title"], "sha": old["sha"], "content": text})
        return {"pull request": ask(f"{REPO}/pulls", "POST", {"base": "main", "head": branch, "title": idea["title"]})["number"]}
    if what == "review":
        return verdict(ask(f"{REPO}/pulls/{which}"))
    if what == "approve":
        return {"state": ask(f"{REPO}/pulls/{which}/reviews", "POST", {"event": "APPROVED", "body": "Checked against the plan"})["state"]}
    if what == "merge":
        ask(f"{REPO}/pulls/{which}/merge", "POST", {"Do": "squash"})
        return {"merged": int(which)}
    sys.exit(__doc__)


def rollback(why):
    done = ask(f"{POLICY}/rollback", "POST", {"why": why})
    branch, first = f"back-to-{done['back to']}-{os.urandom(3).hex()}", True
    for zone, wanted in done.pop("zones").items():
        path = f"zones/{zone}.json"
        there = ask(f"{REPO}/contents/{path}")
        if json.loads(base64.b64decode(there["content"])) != wanted:
            text = base64.b64encode((json.dumps(wanted, indent=2) + "\n").encode()).decode()
            ask(f"{REPO}/contents/{path}", "PUT", {"message": f"Go back to {done['back to']}: {why}", "sha": there["sha"], "content": text, **({"branch": "main", "new_branch": branch} if first else {"branch": branch})})
            first = False
    if not first:
        done["pull request"] = ask(f"{REPO}/pulls", "POST", {"base": "main", "head": branch, "title": f"Go back to {done['back to']}: {why}"})["number"]
    return done


def unexplained():
    """One line for each pair and port. A machine that tried many ports is one line, since that's a scan and no application."""
    asked, tried = {(q["from"], q["to"], q["port"]) for q in ask(f"{POLICY}/questions")}, {}
    for r in ask(f"{RECORDS}/records?answer=no%20rule%20names&last=5000"):
        if (r["from"], r["to"], r["port"]) not in asked:
            tried.setdefault((r["from"], r["to"]), set()).add(r["port"])
    return [{"from": f, "to": t, "port": p} for (f, t), ports in sorted(tried.items()) for p in (sorted(ports) if len(ports) <= SCAN else [f"{len(ports)} ports, as a scan does"])]


def main(what="", *words):
    if what in ("plan", "rules", "notices", "questions"):
        return ask(f"{POLICY}/{what}")
    if what == "list":
        return ask(f"{POLICY}/zones")
    if what == "rule":
        return rule(*words)
    if what == "flows":
        return ask(f"{RECORDS}/records?last=20" + (f"&answer={words[0]}" if words else ""))
    if what == "alerts" and list(words[:1]) == ["--wait"] and len(words) > 1:
        return wait_for(lambda: ask(f"{RECORDS}/alerts?last=20"), *words[1:])
    if what == "alerts":
        return ask(f"{RECORDS}/alerts?last=20")
    if what == "unexplained":
        return unexplained()
    if what == "question" and len(words) > 4:
        return ask(f"{POLICY}/questions", "POST", {"from": words[0], "to": words[1], "port": int(words[2]), "until": words[3], "question": " ".join(words[4:])})
    if what == "live":
        return ask(f"{WALL}/live")
    if what == "again":
        return ask(f"{POLICY}/again", "POST", {})
    if what == "rollback":
        return rollback(" ".join(words) or "it stopped a service")
    if what in ("isolate", "release") and words:
        return ask(f"{WALL}/{what}", "POST", {"zone": words[0], "why": " ".join(words[1:])})
    if what == "load":
        approved = json.loads(Path("/evidence/approved.json").read_text())
        return ask(f"{WALL}/rules", "POST", json.dumps(approved, sort_keys=True).encode(), {"X-Signature": Path("/evidence/approved.sig").read_text()})
    sys.exit(__doc__)


try:
    print(json.dumps(main(*sys.argv[1:]), indent=1))
except No as no:
    try:
        said = json.loads(no.why)
        said = said.get("why") or said.get("message") or no.why
    except (ValueError, AttributeError):
        said = no.why
    sys.exit(f"refused ({no.code}): {said}")
except (FileNotFoundError, ValueError) as error:
    sys.exit(f"that isn't something this command knows: {error}")
except OSError as error:
    sys.exit(f"no answer: {getattr(error, 'reason', error)}")
