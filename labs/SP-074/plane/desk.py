#!/usr/bin/env python3
"""
failover status                        which site is in use, the databases, the outside checks and the traffic
failover order SITE --lost "why"       order a move to SITE because the other one is lost. It takes a critical account
failover order SITE --planned "why"    order a planned move, or the return: 5% of the traffic, 25%, then all of it
failover approve                       approve the order that waits, as a second person
failover withdraw                      take back an order that nobody approved yet. After 10 minutes it runs out by itself
failover watch                         wait until the move has ended, and show its steps
failover save                          after a move from a lost site: keep the bookings that only the old site has
failover merge                         add them to the bookings. The service owner decides
failover repair                        make the old site's databases fresh copies of the new one
failover moves                         the record of the last moves and rehearsals
failover fault NUMBER "what" "fix"     add a fault and its fix to the record of a move
failover check                         run the daily check of the standby now
failover release VERSION               release a version, one copy at a time
failover dependencies                  what each site needs from elsewhere, and what doesn't answer now
failover alerts                        the last alerts
failover alerts --wait "WORDS" [SECONDS] [SINCE]    wait for a new alert with those words, and fail without one
failover copies                        the earlier copies of the bookings
failover restore TABLE "TIME"          bring back a table that is gone, as it was at that time
"""

import json
import os
import subprocess
import sys
import time

from common import No, call, order_text, sign, stamp

FAILOVER, CODE, COPIES, LOG = (f"https://{n}.osa.test:8443" for n in ("failover", "site-code", "copies", "site-log"))
KEY = "/keys/move-key.pem"


def show(data):
    print(json.dumps(data, indent=1, ensure_ascii=False))


def signature(text):
    """An ordinary account has no move key. Failover control refuses its order, and records it."""
    return sign(text, KEY) if os.path.exists(KEY) else ""


def order(site, kind, why):
    now = call(f"{FAILOVER}/status")
    one = {"number": now["next number"], "to": site, "kind": kind.removeprefix("--"), "asked": round(time.time()), "why": why}
    return call(f"{FAILOVER}/orders", "POST", {**one, "signature": signature(order_text(one))}, timeout=10)


def approve():
    waits = call(f"{FAILOVER}/status")["order"]
    if not waits:
        raise No(409, "no order waits")
    print(f"order {waits['number']}: move to {waits['to']} ({waits['kind']}), asked by {waits['by']}: {waits['why']}")
    return call(f"{FAILOVER}/approve", "POST", {"signature": signature(order_text(waits) + "|approved")}, timeout=10)


def watch():
    seen, until = 0, time.time() + 240
    while time.time() < until:
        try:
            now = call(f"{FAILOVER}/status")["order"]
        except OSError:
            now = {}
        if now is None:
            break
        for step in now.get("steps", [])[seen:]:
            seen += 1
            print(f"{step['after']:>6} s  {step['what']}", flush=True)
        time.sleep(0.5)
    return call(f"{FAILOVER}/moves")[-1]


def wait_for(words, seconds="120", since=""):
    since, until = since or stamp(), time.time() + int(seconds)
    while time.time() < until:
        try:
            if found := [a for a in call(f"{LOG}/alerts") if a["time"] >= since and words.lower() in a["what"].lower()]:
                return found[0]
        except OSError:
            pass   # the log may be out of reach for a moment
        time.sleep(1)
    raise No(404, f"no alert with those words in {seconds} seconds")


COMMANDS = {
    "status": (0, lambda: call(f"{FAILOVER}/status")), "moves": (0, lambda: call(f"{FAILOVER}/moves")), "order": (3, order), "approve": (0, approve), "withdraw": (0, lambda: call(f"{FAILOVER}/withdraw", "POST", {})), "watch": (0, watch),
    "save": (0, lambda: call(f"{FAILOVER}/save", "POST", {}, timeout=60)), "merge": (0, lambda: call(f"{FAILOVER}/merge", "POST", {}, timeout=60)), "repair": (0, lambda: call(f"{FAILOVER}/repair", "POST", {}, timeout=180)),
    "fault": (3, lambda n, what, fix: call(f"{FAILOVER}/faults", "POST", {"number": n, "what": what, "fix": fix})),
    "check": (0, lambda: call(f"{CODE}/check", "POST", {}, timeout=90)), "release": (1, lambda v: call(f"{CODE}/release", "POST", {"version": v}, timeout=180)), "dependencies": (0, lambda: call(f"{CODE}/dependencies", timeout=30)),
    "alerts": (0, lambda: call(f"{LOG}/alerts")), "copies": (0, lambda: call(f"{COPIES}/copies", timeout=20)), "restore": (2, lambda table, at: call(f"{COPIES}/restore", "POST", {"table": table, "at": at}, timeout=180)),
}

if __name__ == "__main__":
    name, words = (sys.argv[1] if len(sys.argv) > 1 else "help"), sys.argv[2:]
    if name == "alerts" and words[:1] == ["--wait"] and len(words) in (2, 3, 4):
        name, words = "wait for an alert", words[1:]
        COMMANDS[name] = (len(words), wait_for)
    if name not in COMMANDS or len(words) != COMMANDS[name][0]:
        print(__doc__.strip())
        sys.exit(name != "help")
    if name == "order" and words[1] not in ("--lost", "--planned"):
        words = [words[0], words[2], words[1]] if words[2] in ("--lost", "--planned") else sys.exit("say --lost or --planned, and why")
    try:
        show(COMMANDS[name][1](*words))
    except No as no:
        try:
            print("refused:", json.loads(no.why)["why"])
        except (ValueError, KeyError):
            print("refused:", no.code, no.why)
        sys.exit(1)
    except (OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"no answer: {error}")
