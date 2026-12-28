#!/usr/bin/env python3
"""
The critical workstation's command. It signs in with the certificate of the person's critical account.

    critical request "why" rules/shop.hcl='path "…" { … }' accounts/old.json=     ask for a change. A name with nothing after = is deleted
    critical add 4 accounts/another.json=                                        add to an open request, which takes its approval away
    critical lock test-01                                                        lock an account
    critical list                                                                open requests
    critical show 4                                                              what a request changes
    critical approve 4                                                           approve somebody else's request
    critical undo 4                                                              put everything request 4 changed back as it was
    critical withdraw 4                                                          take your own request back
    critical status 4                                                            what became of it

Instead of a number, `last` means the newest open request. For undo it means the newest one that ran.
"""

import json
import sys
import time

from common import REPO, WORKFLOW, Caller, Refused, count

me = Caller("/me.pem", "/me-key.pem", None)


def pull(number):
    return me.ask(f"{WORKFLOW}{REPO}pulls/{number}")


def parse(args):
    changes = dict(a.split("=", 1) for a in args if "=" in a)
    if len(changes) != len(args) or not changes:
        raise SystemExit("write each change as path=text, or path= to delete it")
    return {path: text + "\n" if text else None for path, text in changes.items()}


def show(number):
    request, files = pull(number), me.changed(number)
    print(f"request {number} by {request['user']['login']}: {request['title']}\nit changes {len(files)}: {count(files)}")
    for path, how in files.items():
        print(f"  {how:<8} {path}")
    return request


def said(number):
    for comment in me.ask(f"{WORKFLOW}{REPO}issues/{number}/comments"):
        print(f"  {comment['user']['login']}: {comment['body']}")


def request(why, changes):
    there = me.files()
    if all((me.text(path) if path in there else None) == text for path, text in changes.items()):
        raise SystemExit("that is how it is already, so there is nothing to ask for")
    number = me.propose(why, changes, f"request-{time.time_ns()}")
    print(f"request {number} is waiting: {why}")


def undo(number):
    old = pull(number)
    if not old["merged"]:
        raise SystemExit(f"request {number} never ran")
    before = old["merge_base"]
    request(f"Undo {number}", {path: me.text(path, before) for path in me.changed(number)})


def main(what, *args):
    if args and args[0] == "last":
        found = [r for r in me.ask(f"{WORKFLOW}{REPO}pulls?state={'closed' if what == 'undo' else 'open'}&limit=50") if r["merged"] or what != "undo"]
        if not found:
            raise SystemExit("no request has run yet" if what == "undo" else "no request is open")
        args = (max(r["number"] for r in found), *args[1:])
    if what == "request":
        request(args[0], parse(args[1:]))
    elif what == "add":
        me.propose("Add to the request", parse(args[1:]), None, onto=pull(args[0])["head"]["ref"])
        print(f"added to request {args[0]}")
    elif what == "lock":
        request(f"Lock {', '.join(args)}", {f"accounts/{a}.json": json.dumps({**json.loads(me.text(f"accounts/{a}.json")), "locked": True}) + "\n" for a in args})
    elif what == "list":
        for r in me.ask(f"{WORKFLOW}{REPO}pulls?state=open&limit=50"):
            print(f"  {r['number']}  {r['user']['login']}: {r['title']}")
    elif what == "show":
        show(args[0])
        said(args[0])
    elif what == "approve":
        me.ask(f"{WORKFLOW}{REPO}pulls/{args[0]}/reviews", "POST", {"event": "APPROVED", "commit_id": show(args[0])["head"]["sha"], "body": "Approved"})
        print(f"approved request {args[0]}")
    elif what == "undo":
        undo(args[0])
    elif what == "withdraw":
        me.ask(f"{WORKFLOW}{REPO}pulls/{args[0]}", "PATCH", {"state": "closed"})
        print(f"took back request {args[0]}")
    elif what == "status":
        print("ran" if (r := pull(args[0]))["merged"] else r["state"])
        said(args[0])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    try:
        main(*(sys.argv[1:] or ["help"]))
    except Refused as error:
        sys.exit(f"refused: {error}")
