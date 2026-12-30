#!/usr/bin/env python3
"""
The command `incident`: a case from the first alert to the last action. A case is a number, or `last`.

  Everybody in the response team, whose rooms and sign-in are their own
  incident cases                            the cases you may see
  incident case last                        everything about one case: facts, times, duties and evidence
  incident check last                       has anybody changed a line of its record?
  incident plan [SERVER]                    the plan. For a server: is it vital, who decides, and which numbers to call
  incident note last "TEXT"                 write a fact into the case
  incident say "TEXT" | read                a message on the team's channel, or the last ones
  incident here                             answer the commander's call
  incident isolated                         which servers are cut off
  incident alerts [--wait WORDS SECONDS [SINCE]]   the last alerts, or the next one with these words

  Omar on duty, and Noor, the deputy
  incident take last                        look at a case. From this moment the company is aware of it
  incident assess last [directory] [spreading] [vital] [personal]   name what is true, and the plan gives the severity
  incident isolate SERVER last "WHY"        cut a server off. A vital one takes the deputy or the commander
  incident collect SERVER last              keep its memory, then its disk, each with a hash
  incident look SERVER last                 what the server says about itself

  Grace, the commander
  incident call "WHY"                       call the team together, or see who answered
  incident decide last "TEXT"               a decision, with your name and the time
  incident admit felix last HOURS           let an analyst of the forensic firm see one case, for that long
  incident release SERVER last "WHY"        let a server back in
  incident action last "WHAT" OWNER DATE "TEST"   what has to change. Without an owner, a date and a test the case stays open
  incident done last N "WHAT THE TEST SHOWED"
  incident close last "WHY"

  June, the lawyer
  incident duties last gdpr uk-gdpr         which reports the law asks for: dora, nis2, nis2-notification, gdpr, uk-gdpr
  incident draft last gdpr                  the first report, from the facts in the case
  incident send last gdpr                   send it to the authority
  incident tell last "TEXT"                 a statement on the status page

  Mei                                       Ines, who owns the three servers
  incident rebuild SERVER last              incident word last "TEXT"        the owner's word on a server
  incident restart SERVER "WHY"             Mei's everyday work, with the company's sign-in
  incident reset WHO                        a new password for ana, ines, mei or nils, or a new key for the program dispatch

  Felix, from the forensic firm             Ana, at an office computer
  incident timeline last disk               incident report "TEXT"           tell the response team about something odd
  incident open last memory | disk PATH     incident use dispatch | files    everyday work
  incident alter last disk                  try to change the evidence

  Lea, a customer
  incident price | status                   the page with prices, or the company's status page
"""

import json
import os
import sys
import time
from pathlib import Path

from common import No, program_call

ME, WHO, TEAM = ("/me.pem", "/me-key.pem"), os.environ.get("WHO", ""), Path("/me.pem").exists()
at = "https://{}:8443/".format
CASES, SIGNIN, CHANNEL, ROOM, ORDERS = at("incident-cases.osa.test"), at("response-signin.osa.test"), at("channel.osa.test"), at("workspace.osa.test"), "https://containment.osa.test:8451/"


def say(what):
    print(what if isinstance(what, str) else json.dumps(what, indent=1, ensure_ascii=False))


def team(url, method="GET", body=None, wait=90):
    """Each command signs in with the key of the team, and uses the pass once."""
    if os.environ.get("EVERYDAY"):   # an administrator's everyday account, which the team's sign-in doesn't know
        return program_call(url, method, body, pair=ME, wait=wait)
    word = program_call(SIGNIN + "pass", "POST", {}, pair=ME)["pass"]
    return program_call(url, method, body, {"Authorization": word}, pair=ME, wait=wait)


def staff(url, method="GET", body=None):
    word = program_call("https://company-signin.osa.test:8443/pass", "POST", {"who": WHO, "password": Path("/password").read_text().strip()}, pair=None)["pass"]
    return program_call(url, method, body, {"Authorization": word}, pair=None)


def alerts(*words):
    file = Path("/evidence/alerts.jsonl")
    read = lambda: [json.loads(x) for x in file.read_text().splitlines()[-80:]] if file.exists() else []
    if words[:1] != ("--wait",):
        return say("\n".join(json.dumps(x) for x in read()[-15:]))
    until, since = time.time() + int(words[2]), words[3] if len(words) > 3 else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    while time.time() < until:
        for one in read():
            if one["time"] >= since and words[1].lower() in json.dumps(one).lower():
                return say(json.dumps(one))
        time.sleep(1)
    sys.exit(f"no alert with those words in {words[2]} seconds")


def plan(server=None):
    whole = team(CASES + "plan")
    if not server:
        return say(whole)
    one = whole["systems"][server]
    who = whole["may"]["isolate a vital system" if one["vital"] else "isolate"]
    say({"system": server, **one, "who may isolate it": {n: p["phones"] for n, p in whole["people"].items() if p["does"] in who}, "the owner's numbers": whole["people"][one["owner"]]["phones"]})


def cases():
    for c in team(CASES + "cases"):
        say(f"{c['n']}  {c['status']}  severity {c['severity'] or 'not assessed'}  {', '.join(c['systems']) or 'no system named'}  {c['title']}  since {c['signal']}  {'taken by ' + c['taken by'] if c['taken by'] else 'nobody has looked at it'}")


def main(word="", *rest):
    post = lambda n, deed, **body: say(team(f"{CASES}cases/{n}/{deed}", "POST", body))
    order = lambda what, server, n, why="": say(team(ORDERS + what, "POST", {"server": server, "case": n, "why": why}))
    act = {
        "cases": cases, "case": lambda n="last": say(team(f"{CASES}cases/{n}")), "check": lambda n="last": say(team(f"{CASES}cases/{n}/check")), "plan": plan, "alerts": alerts,
        "note": lambda n, text: post(n, "notes", text=text), "word": lambda n, text: post(n, "notes", text=text), "say": lambda text: say(team(CHANNEL + "messages", "POST", {"text": text})), "read": lambda: say(team(CHANNEL + "messages")),
        "here": lambda: say(team(CHANNEL + "here", "POST", {})), "call": lambda why=None: say(team(CHANNEL + "calls", "POST", {"why": why}) if why else team(CHANNEL + "calls")), "isolated": lambda: say(team(ORDERS + "isolated")),
        "take": lambda n: post(n, "take"), "assess": lambda n, *yes: post(n, "assess", yes=yes), "decide": lambda n, text: post(n, "decide", text=text),
        "isolate": lambda server, n, why: order("isolate", server, n, why), "collect": lambda server, n: order("collect", server, n), "release": lambda server, n, why: order("release", server, n, why), "rebuild": lambda server, n: order("rebuild", server, n),
        "look": lambda server, n: order("look", server, n), "admit": lambda who, n, hours: say(team(SIGNIN + "guests", "POST", {"who": who, "case": team(f"{CASES}cases/{n}")["n"], "hours": hours})),
        "action": lambda n, what, owner=None, by=None, test=None: post(n, "actions", what=what, owner=owner, by=by, test=test), "done": lambda n, which, seen: post(n, "done", n=which, seen=seen), "close": lambda n, why: post(n, "close", why=why),
        "duties": lambda n, *which: post(n, "duties", duties=which), "draft": lambda n, duty: post(n, "draft", duty=duty), "send": lambda n, duty: post(n, "send", duty=duty), "tell": lambda n, text: post(n, "tell", text=text),
        "timeline": lambda n, item="disk": say(team(ROOM + "timeline", "POST", {"case": n, "item": item})), "open": lambda n, item, path="": say(team(ROOM + "read", "POST", {"case": n, "item": item, "path": path})), "alter": lambda n, item: say(team(ROOM + "alter", "POST", {"case": n, "item": item})),
        "restart": lambda server, why: say(staff(at(f"{server}.osa.test") + "restart", "POST", {"why": why})), "reset": lambda who: say(staff(at("company-signin.osa.test") + "reset", "POST", {"who": who})), "use": lambda server: say(staff(at(f"{server}.osa.test") + "work")),
        "report": lambda text: say(program_call("https://incident-cases.osa.test:8444/reports", "POST", {"who": WHO, "text": text}, pair=None)),
        "price": lambda: say(program_call(at("quotes.osa.test") + "price", pair=None, wait=6)), "status": lambda: say(program_call(at("status.labs.test"), pair=None, wait=6)),
    }.get(word)
    if not act:
        sys.exit(__doc__)
    try:
        act(*rest)
    except No as no:
        sys.exit(f"{no.code} {no.why}")
    except (TypeError, KeyError):
        sys.exit(f"`incident {word}` needs other words. `incident help` lists them")
    except OSError as error:
        sys.exit(f"no answer: {error}. The other side may be off or cut off, or the network doesn't allow this from your desk")


if __name__ == "__main__":
    main(*sys.argv[1:])
