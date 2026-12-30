#!/usr/bin/env python3
"""
The command `patches`: which systems have a flaw, what comes first, and how the fix gets out.

  Everybody at a desk
  patches list                              the open findings, in the order to fix them
  patches systems                           every system with its owner, and what runs on it
  patches where lab-greeting 1.4.0          every system that has this version of a program
  patches news                              the flaws that the feeds know, and which ones are under attack
  patches rollouts                          the last rollouts, and the stage each one is at
  patches exceptions                        what was accepted for a time, by whom and until when
  patches rules                             the words that the web filter stops

  Lea, a customer, and Ana at an office computer
  patches greet [NAME]                      open the greeting on the web, through the web filter
  patches knock press 22                    Ana: does that port answer?

  Grace, the security manager
  patches times [now|soon|web|critical|routine HOURS]   the fix times, or a new one

  Omar, in security operations, and Mei
  patches alerts [--wait WORDS SECONDS [SINCE]]    the last alerts, or the next one with these words

  Omar
  patches block WORD "WHY"                  the web filter stops every call with this word, within seconds
  patches unblock WORD                      take that rule away again

  Mei, who runs the patch service
  patches fetch 1.5.0                       fetch an update from the maker. A wrong signature keeps it out
  patches roll 1.5.0 "WHY" [--copy]         ask for a rollout in stages. --copy keeps a copy of each disk from before
  patches adopt new-1 OWNER inside          give a system that the scanner found an owner. Or: internet, isolated

  Ines and Noor
  patches approve [last|N]                  the second person for a rollout
  patches except N DAYS WORD "WHY"          the owner asks to leave finding N open for a time, with the rule that blocks it today

  Paul, who answers for the risk
  patches accept N                          approve that exception
"""

import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from common import No, program_call

FINDINGS, PATCH, ME, ALERTS = "https://findings.osa.test:8443/", "https://patch.osa.test:8443/", ("/me.pem", "/me-key.pem"), Path("/evidence/alerts.jsonl")


def ask(url, method="GET", body=None):
    return program_call(url, method, body, pair=ME)


def show(what):
    print(json.dumps(what, indent=1, ensure_ascii=False))


def lines(rows):
    for r in rows:
        print("  ".join(f"{k} {v}" for k, v in r.items() if v not in (None, "")))


def alerts(*words):
    read = lambda: [json.loads(x) for x in ALERTS.read_text().splitlines()[-60:]] if ALERTS.exists() else []
    if words[:1] != ("--wait",):
        return lines(read()[-15:])
    text, seconds, since = words[1], int(words[2]), words[3] if len(words) > 3 else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    until = time.time() + seconds
    while time.time() < until:
        for one in read():
            if one["time"] >= since and text.lower() in json.dumps(one).lower():
                return print(json.dumps(one))
        time.sleep(1)
    sys.exit(f"no alert with those words in {seconds} seconds")


def greet(name="stranger"):
    context = ssl.create_default_context(cafile="/lab/trust.pem")
    try:
        with urllib.request.urlopen(f"https://greeting.osa.test:8443/hello?name={urllib.parse.quote(name)}", context=context, timeout=10) as answer:
            print(answer.status, answer.read().decode())
    except urllib.error.HTTPError as error:
        sys.exit(f"{error.code} {error.read().decode()}")


def knock(name, port):
    try:
        socket.create_connection((f"{name}.osa.test", int(port)), 3).close()
        print("open")
    except OSError as error:
        sys.exit(f"shut: {error}")


def main(word="", *rest):
    act = {
        "list": lambda: lines(ask(FINDINGS + "findings")) or None, "systems": lambda: lines({"system": n, **s} for n, s in ask(FINDINGS + "systems").items()),
        "where": lambda: print("\n".join(ask(f"{FINDINGS}where?package={rest[0]}&version={rest[1]}")) or "nowhere"), "news": lambda: show(ask(FINDINGS + "news")),
        "rollouts": lambda: lines(ask(PATCH + "rollouts")), "exceptions": lambda: lines(ask(FINDINGS + "exceptions").values()), "rules": lambda: lines(ask(FINDINGS + "rules").values()),
        "times": lambda: show(ask(FINDINGS + "times", "POST", {"which": rest[0], "hours": rest[1]}) if rest else ask(FINDINGS + "times")), "alerts": lambda: alerts(*rest), "greet": lambda: greet(*rest), "knock": lambda: knock(rest[0], rest[1]),
        "block": lambda: show(ask(FINDINGS + "rules", "POST", {"word": rest[0], "why": rest[1]})), "unblock": lambda: show(ask(f"{FINDINGS}rules?word={urllib.parse.quote(rest[0])}", "DELETE")),
        "fetch": lambda: show(ask(PATCH + "fetch", "POST", {"version": rest[0]})), "roll": lambda: show(ask(PATCH + "rollouts", "POST", {"version": rest[0], "why": rest[1], "copy": "--copy" in rest})),
        "approve": lambda: show(ask(PATCH + "rollouts/approve", "POST", {"n": rest[0] if rest else "last"})), "adopt": lambda: show(ask(FINDINGS + "systems", "POST", {"system": rest[0], "owner": rest[1], "exposure": rest[2]})),
        "except": lambda: show(ask(FINDINGS + "exceptions", "POST", {"finding": rest[0], "days": rest[1], "block": rest[2], "why": rest[3]})), "accept": lambda: show(ask(FINDINGS + "exceptions/approve", "POST", {"n": rest[0]})),
    }.get(word)
    if not act:
        sys.exit(__doc__)
    try:
        act()
    except No as no:
        sys.exit(f"{no.code} {no.why}")
    except IndexError:
        sys.exit(__doc__)
    except OSError as error:
        sys.exit(f"no answer: {error}. The network may not allow this from your desk")


if __name__ == "__main__":
    main(*sys.argv[1:])
