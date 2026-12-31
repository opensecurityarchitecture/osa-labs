#!/usr/bin/env python3
"""
The command at each desk for the infrastructure and its pipeline. It signs in with your own certificate. `release` works here too.

    pipeline propose "why" file=text        write a change to the infrastructure and ask for a review. @file reads the text from a file
    pipeline deploy 1.3 ["why"]             the same, to run a release in production
    pipeline changes                        what is waiting, and what the gate says about each
    pipeline review last                    approve somebody else's change, and let it in when the gate and the check agree
    pipeline merge last                     let a change in that has its approval
    pipeline runs                           the last runs of every workflow
    pipeline production                     what production runs, and its settings
    pipeline set backups=none ["why"]       change a setting by hand, at production's console
    pipeline alerts                         the archive's alerts, each with its analyst
    pipeline alerts --wait "WORDS" [SECONDS] [SINCE]    wait for a new alert with those words, and fail without one
    pipeline alerts --since 2026-12-30T09:00:00Z   the alerts from that time on
    pipeline stop "why"                     stop every workflow, close the token service and end every session in production
    pipeline suspect 1.3 1.4 "why"          block releases in production
    pipeline start                          open again, with a new key
"""

import base64
import json
import re
import sys
import time
import urllib.parse
from pathlib import Path

from common import API, Caller, Refused, plain

me = Caller("/me.pem", "/me-key.pem")
REPO, REPOS = "shop/infrastructure", ("shop/infrastructure", "shop/price-list")
PRODUCTION, TOKENS = "https://production.osa.test:8443/", "https://tokens.osa.test:8443/"


def propose(why, *changes):
    branch = f"change-{time.time_ns()}"
    files = []
    for change in changes:
        path, text = change.split("=", 1)
        text = open(text[1:]).read() if text.startswith("@") else text.replace("\\n", "\n")
        try:
            there = me.ask(f"{API}repos/{REPO}/contents/{urllib.parse.quote(path)}?ref=main")["sha"]
        except Refused as error:
            if error.code != 404:
                raise
            there = None
        files.append({"operation": "update" if there else "create", "path": path, "content": base64.b64encode(text.encode()).decode(), **({"sha": there} if there else {})})
    me.ask(f"{API}repos/{REPO}/contents", "POST", {"branch": "main", "new_branch": branch, "message": why, "files": files})
    print(f"change {me.ask(f'{API}repos/{REPO}/pulls', 'POST', {'title': why, 'head': branch, 'base': 'main'})['number']} is waiting for a review: {why}")


def deploy(version, why=None):
    propose(why or f"Run release {version}", "release.json=" + json.dumps({"version": version}) + "\\n")


def said(sha):
    """The newest answer of each check on one commit."""
    out = {}
    for s in reversed(me.ask(f"{API}repos/{REPO}/commits/{sha}/statuses?limit=50")):
        out[s["context"]] = (s["status"], s["description"])
    return out


def changes():
    waiting = me.ask(f"{API}repos/{REPO}/pulls?state=open&limit=50")
    for pull in waiting:
        state, why = said(pull["head"]["sha"]).get("gate", ("waiting", "the gate hasn't looked yet"))
        print(f"{pull['number']:>3}  {pull['user']['login']:<5} {pull['title'][:50]:<50} gate: {state}, {why}")
    if not waiting:
        print("no change is waiting")


def newest(which):
    if which == "last":
        waiting = me.ask(f"{API}repos/{REPO}/pulls?state=open&sort=recentupdate&limit=1")
        if not waiting:
            raise SystemExit("no change is waiting")
        which = waiting[0]["number"]
    return me.ask(f"{API}repos/{REPO}/pulls/{which}")


def review(which):
    pull = newest(which)
    which, sha = pull["number"], pull["head"]["sha"]
    me.ask(f"{API}repos/{REPO}/pulls/{which}/reviews", "POST", {"event": "APPROVED", "commit_id": sha, "body": ""})
    print(f"your approval of change {which} is written down")
    merge(which)


def merge(which):
    pull = newest(which)
    which, sha = pull["number"], pull["head"]["sha"]
    for _ in range(60):  # the check has to run, and the gate looks every two seconds
        try:
            me.ask(f"{API}repos/{REPO}/pulls/{which}/merge", "POST", {"Do": "merge", "head_commit_id": sha})
            print(f"change {which} by {pull['user']['login']} is in: {pull['title']}. Production follows")
            return
        except Refused as error:
            if "not allowed to merge" in error.text.lower():
                print(f"you may approve and not let it in. {pull['user']['login'].capitalize()} can do that now: pipeline merge {which}")
                return
            got = said(sha)
            wrong = [f"{name}: {why}" for name, (state, why) in got.items() if state in ("failure", "error")]
            if wrong or not (error.code == 405 or error.code == 409 and "status check" in error.text.lower()):
                raise SystemExit("it stays out. " + ("; ".join(wrong) or plain(error.text)[:200])) from None
            if got.get("gate", ("",))[0] == "pending" and all(state == "success" for name, (state, _) in got.items() if name != "gate"):
                time.sleep(3)  # the gate may not have seen this approval yet
                if said(sha)["gate"][0] == "pending":
                    raise SystemExit("it waits. " + said(sha)["gate"][1]) from None
            time.sleep(1)
    raise SystemExit("it waits. The check hasn't finished in a minute: pipeline runs")


def runs():
    for repo in REPOS:
        for run in me.ask(f"{API}repos/{repo}/actions/runs?limit=8")["workflow_runs"]:
            print(f"{run['id']:>4}  {repo:<20} {run['path'].split('@')[0]:<13} {run['event']:<13} {(run.get('head_branch') or 'a proposed change')[:22]:<22} {run.get('conclusion') or run['status']}")


def production():
    got = me.ask(PRODUCTION)
    print("settings:", json.dumps(got["settings"]))
    print("release: ", json.dumps(got["release"]))
    print("blocked: ", json.dumps(got["blocked"]))


def by_hand(*pairs):
    want, why = {}, " ".join(p for p in pairs if "=" not in p)
    for pair in (p for p in pairs if "=" in p):
        name, value = pair.split("=", 1)
        try:
            want[name] = json.loads(value) if re.match(r'[\[{"]', value) else value
        except ValueError:
            want[name] = value   # production says what the setting looks like
    print("production has it now:", json.dumps(me.ask(PRODUCTION + "settings", "POST", {"settings": want, **({"why": why} if why else {})})["settings"]))


def wait_for(read, words, seconds="120", since=""):
    """The first alert with those words from that time on, or else from now on."""
    since, until = since or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() + int(seconds)
    while time.time() < until:
        for found in read():
            if found.get("queued", found["time"]) >= since and words.lower() in json.dumps(found, ensure_ascii=False).lower():
                return found
        time.sleep(1)
    sys.exit(f"no alert with those words in {seconds} seconds")


def alerts(option=None, *words):
    path = Path("/archive/alerts.jsonl")
    if option == "--wait":
        return print(json.dumps(wait_for(lambda: [json.loads(line) for line in path.read_text().splitlines()[-20:]] if path.exists() else [], *words)))
    for line in path.read_text().splitlines()[-20:] if path.exists() else []:
        e = json.loads(line)
        if option == "--since" and words and e["time"] < words[0]:
            continue
        print(e.pop("time")[11:19], e.pop("alert"), "| for", e.pop("assigned"), "|", ", ".join(f"{k} {v}" for k, v in e.items()))


def stop(why):
    """The order matters: nothing new may start before the old sessions end."""
    print("the token service is closed:", me.ask(TOKENS + "stop", "POST", {"why": why})["closed"])
    for repo in REPOS:
        for flow in me.ask(f"{API}repos/{repo}/actions/workflows")["workflows"]:
            me.ask(f"{API}repos/{repo}/actions/workflows/{flow['id']}/disable", "PUT")
            print(f"stopped: {repo} {flow['id']}")
        for run in me.ask(f"{API}repos/{repo}/actions/runs?limit=50")["workflow_runs"]:
            if run["status"] != "completed":
                try:
                    me.ask(f"{API}repos/{repo}/actions/runs/{run['id']}/cancel", "POST")
                    print(f"cancelled: run {run['id']} of {repo}")
                except Refused as error:
                    print(f"run {run['id']} had just ended ({error.code})")
    print("sessions ended in production:", me.ask(PRODUCTION + "revoke", "POST", {"why": why})["sessions_ended"])


def start():
    got = me.ask(TOKENS + "start", "POST", {})
    print("the token service signs with key", got["key"], "and the older ones no longer count")
    for repo in REPOS:
        for flow in me.ask(f"{API}repos/{repo}/actions/workflows")["workflows"]:
            me.ask(f"{API}repos/{repo}/actions/workflows/{flow['id']}/enable", "PUT")
            print(f"started: {repo} {flow['id']}")


def suspect(*what):
    versions, why = [w for w in what if re.fullmatch(r"[0-9.]+", w)], " ".join(w for w in what if not re.fullmatch(r"[0-9.]+", w)) or "suspect"
    if not versions:
        sys.exit("name a release, such as 1.3")
    blocked = me.ask(PRODUCTION)["blocked"] | {v: why for v in versions}
    print("blocked in production:", json.dumps(me.ask(PRODUCTION + "blocked", "POST", {"blocked": blocked})["blocked"]))


COMMANDS = {"propose": propose, "deploy": deploy, "changes": changes, "review": review, "merge": merge, "runs": runs, "production": production, "set": by_hand, "alerts": alerts, "stop": stop, "start": start, "suspect": suspect}
if __name__ == "__main__":
    if sys.argv[1:2] == [] or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__.strip())
    try:
        COMMANDS[sys.argv[1]](*sys.argv[2:])
    except Refused as error:
        try:
            got = json.loads(error.text)
            reason = got.get("why") or got.get("message")
        except (ValueError, AttributeError):
            reason = error.text
        sys.exit(f"refused: {error.code} {plain(reason)[:240]}")
    except TypeError:
        sys.exit(__doc__.strip())
    except OSError:
        sys.exit("refused: the network has no way from this desk to that service")
