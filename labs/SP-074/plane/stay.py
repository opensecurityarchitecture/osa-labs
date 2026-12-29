#!/usr/bin/env python3
"""
stay book NIGHTS ["a note"]    book a stay
stay list                      your last bookings
stay pay NUMBER                pay for one
stay sign-in                   sign in again. The others do it when they have to
stay watch SECONDS             look at your bookings twice a second, and say when the page fails and when it's back
stay rush SECONDS              customers, payments and exports all at once: about twice what one site can carry
"""

import collections
import json
import os
import random
import sys
import threading
import time
from pathlib import Path

from common import No, call
from helpers import code

SITE, DEVICE = "https://bookings.osa.test:8443", Path(os.environ.get("DEVICE", "/device"))


def ask(path, method="GET", body=None, token=None, timeout=8):
    return call(SITE + path, method, body, {"Authorization": f"Bearer {token}"} if token else {}, timeout, pair=None)


def sign_in(password=None):
    me = json.loads((DEVICE / "me.json").read_text())
    got = ask("/sign-in", "POST", {"name": me["name"], "password": password or me["password"], "code": code(me["secret"], int(time.time() // 30))})
    (DEVICE / "session").write_text(got["token"])
    return got


def signed_in(path, method="GET", body=None):
    session = DEVICE / "session"
    try:
        if session.exists():
            return ask(path, method, body, session.read_text())
    except No as no:
        if no.code != 401:
            raise
    return ask(path, method, body, sign_in()["token"])


def book(nights, note=""):
    """The request carries a number of its own, so asking again after a fault doesn't book twice. Each new try waits longer, and never the same time as everybody else."""
    body, last = {"nights": int(nights), "note": note, "request": os.urandom(8).hex()}, None
    for turn in range(4):
        try:
            return signed_in("/bookings", "POST", body)
        except No as no:
            if no.code != 503:
                raise
            last = no
        except OSError as error:
            last = No(503, json.dumps({"why": f"no answer: {error}"}))
        time.sleep(random.uniform(0.5, 1) * 2 ** turn / 2)
    raise last


def watch(seconds):
    until, bad, longest = time.time() + float(seconds), None, 0
    token = sign_in()["token"]
    while time.time() < until:
        try:
            ask("/bookings", token=token, timeout=2)
            if bad:
                longest = max(longest, time.time() - bad)
                print(f"{time.strftime('%H:%M:%S')} the page is back after {time.time() - bad:.1f} s", flush=True)
            bad = None
        except (No, OSError) as error:
            if not bad:
                bad = time.time()
                print(f"{time.strftime('%H:%M:%S')} the page fails: {str(error)[:120]}", flush=True)
        time.sleep(0.5)
    return {"watched": f"{seconds} s", "longest time without the page": round(longest, 1), "fails now": bool(bad)}


def rush(seconds):
    """Forty customers at once and thirty exports. Each waits for its answer, and asks again."""
    until, got, lock, took = time.time() + float(seconds), collections.defaultdict(collections.Counter), threading.Lock(), collections.defaultdict(list)
    token, mine = sign_in()["token"], book(1, "rush")["ref"]
    me = json.loads((DEVICE / "me.json").read_text())

    def one(kind):
        while time.time() < until:
            begun = time.time()
            try:
                if kind == "sign-in":
                    ask("/sign-in", "POST", {"name": me["name"], "password": me["password"], "code": code(me["secret"], int(time.time() // 30))})
                elif kind == "payment":
                    ask("/pay", "POST", {"ref": mine}, token)
                else:
                    ask({"export": "/export", "page": "/bookings"}[kind], token=token)
                said = "served"
            except No as no:
                said = f"refused with {no.code}"
            except OSError:
                said = "no answer"
            with lock:
                got[kind][said] += 1
                took[kind].append(time.time() - begun)
            if said != "served":
                time.sleep(random.uniform(0.1, 0.4))
    crowd = [threading.Thread(target=one, args=(kind,)) for kind, n in (("sign-in", 4), ("payment", 4), ("page", 32), ("export", 30)) for _ in range(n)]
    for t in crowd:
        t.start()
    for t in crowd:
        t.join()
    return {kind: {**answers, "slowest answer": round(max(took[kind]), 1)} for kind, answers in got.items()}


COMMANDS = {"book": (book, 1, 2), "list": (lambda: signed_in("/bookings"), 0, 0), "pay": (lambda ref: signed_in("/pay", "POST", {"ref": ref}), 1, 1), "sign-in": (sign_in, 0, 1), "watch": (watch, 1, 1), "rush": (rush, 1, 1)}

if __name__ == "__main__":
    name, words = (sys.argv[1] if len(sys.argv) > 1 else "help"), sys.argv[2:]
    if name not in COMMANDS or not COMMANDS[name][1] <= len(words) <= COMMANDS[name][2]:
        print(__doc__.strip())
        sys.exit(name != "help")
    try:
        got = COMMANDS[name][0](*words)
        print(json.dumps({k: v for k, v in got.items() if k != "token"} if isinstance(got, dict) else got, indent=1, ensure_ascii=False))
    except No as no:
        try:
            print(f"refused ({no.code}):", json.loads(no.why)["why"])
        except (ValueError, KeyError):
            print("refused:", no.code, no.why)
        sys.exit(1)
    except OSError as error:
        sys.exit(f"no answer: {error}")
