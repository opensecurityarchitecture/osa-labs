"""
Keeps the pipeline's records in the security zone, where nobody who runs the pipeline can write. It fetches them itself: each run with its log, and
each event at the code server's door. It only ever adds. What is in the archive and gone from the code server was deleted, and that is an alert.
"""

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path

from common import API, Caller, Refused, fresh, plain

REPOS, FOLDER = ("shop/price-list", "shop/infrastructure"), ".gitea/workflows/"
OUT, DOOR = Path("/archive"), Path("/door-log/door.jsonl")
ALERTS, EVENTS, DRIFT = OUT / "alerts.jsonl", OUT / "events.jsonl", "production isn't as written"
# Calls that change who or what can run in the pipeline
KEYS = {r"/(keys|hooks|tokens|collaborators/[^/]+)$": "a new key, hook or helper on the code server", r"/runners/registration-token$": "somebody asked for a token that adds a runner",
        r"/actions/(secrets|variables)/": "a stored secret or variable changed", r"/branch_protections": "a branch rule changed"}


def add(record, **what):
    with lock, record.open("a") as log:
        log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **what}) + "\n")


def alert(kind, **what):
    """A case for the analyst on duty. The same thing opens one case in ten minutes."""
    key = kind + json.dumps(what, sort_keys=True)
    if time.time() - told.get(key, 0) > 600:
        told[key] = time.time()
        add(ALERTS, alert=kind, assigned="omar", **what)


def copy_runs(repo):
    """Each finished run once, with its log and a checksum. A run that was here and is gone was deleted."""
    kept = OUT / "runs" / repo.replace("/", "-")
    kept.mkdir(parents=True, exist_ok=True)
    there, page = {}, 1
    while more := me.ask(f"{API}repos/{repo}/actions/runs?limit=50&page={page}")["workflow_runs"]:
        there |= {r["id"]: r for r in more}
        page += 1
    for ident, run in sorted(there.items()):
        if run["status"] != "completed" or (kept / f"{ident}.json").exists():
            continue
        log = b""
        for job in me.ask(f"{API}repos/{repo}/actions/runs/{ident}/jobs")["jobs"]:
            try:
                log += me.send(f"{API}repos/{repo}/actions/jobs/{job['id']}/logs")
            except Refused as error:
                if error.code != 404:
                    raise
                log += b"no log: this job was cancelled before it started\n"
        (kept / f"{ident}.log").write_bytes(log)
        text = json.dumps({"run": ident, "workflow": run["path"], "event": run["event"], "branch": run.get("head_branch"), "commit": run["head_sha"], "started_by": run["actor"]["login"],
                           "conclusion": run["conclusion"], "completed": run["completed_at"], "log_sha256": hashlib.sha256(log).hexdigest()})
        with os.fdopen(os.open(kept / f"{ident}.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o444), "w") as file:  # a second copy of a run is refused
            file.write(text)
        compared = run["path"].split("@")[0].endswith("drift.yml")
        if compared and run["conclusion"] == "success":
            for key in [k for k in list(told) if k.startswith(DRIFT)]:   # the difference is gone, so when it comes back it's a new case
                del told[key]
        elif compared and run["conclusion"] == "failure":
            for line in re.findall(r"(\S[^\n]* in production, [^\n]* in the code[^\n]*)", log.decode(errors="replace")):
                alert(DRIFT, difference=re.sub(r"^\S+Z ", "", line))
        elif run["conclusion"] == "failure" and run.get("head_branch") == "main" and run["event"] == "push":
            alert("a run on the main branch failed", repository=repo, run=ident, workflow=run["path"].split("@")[0])
    for file in kept.glob("*.json"):
        if int(file.stem) not in there and file not in gone:
            gone.add(file)
            alert("a run was deleted from the code server", repository=repo, run=int(file.stem))


def look_at_workflows(repo):
    """
    Every branch counts: a workflow on a test branch runs there as well. What the main branch has run is known. Anything else is news on each branch
    where it appears, also when the same file was seen on another one before.
    """
    for branch in sorted(me.ask(f"{API}repos/{repo}/branches?limit=50"), key=lambda b: b["name"] != "main"):
        sha = branch["commit"]["id"]
        if (repo, sha) in seen:
            continue
        try:
            files = me.ask(f"{API}repos/{repo}/contents/{FOLDER.rstrip('/')}?ref={sha}")
        except Refused as error:
            if error.code != 404:
                raise
            files = []
        for file in files:
            version, main = (repo, file["path"], file["sha"]), branch["name"] == "main"
            if version not in on_main and (branch["name"], *version) not in known:
                before = version in {k[1:] for k in known}
                known.add((branch["name"], *version))
                if main:
                    on_main.add(version)
                    if before:   # it had its alert on the branch that it came from
                        continue
                asks = sorted(set(re.findall(r"secrets\.([A-Za-z_]+)|id-token|audience", me.text(repo, file["path"], sha))) - {""})
                if begun:
                    alert("a new or changed workflow", repository=repo, branch=branch["name"], file=file["path"], by=branch["commit"]["author"]["username"] or branch["commit"]["author"]["name"], asks_for=asks)
        seen.add((repo, sha))


def look_at_merges(repo):
    """A change on the main branch that the gate never passed. It follows the main line: the commits inside a merged change came through the gate with it."""
    recent = me.ask(f"{API}repos/{repo}/commits?sha=main&limit=30&stat=false&files=false")
    there, line, sha = {c["sha"]: c for c in recent}, [], recent[0]["sha"]
    while sha in there:
        line.append(there[sha])
        sha = next((p["sha"] for p in there[sha]["parents"]), "")
    for commit in line:
        if (repo, commit["sha"], "main") in seen:
            continue
        if begun:
            try:
                pull = me.ask(f"{API}repos/{repo}/commits/{commit['sha']}/pull")
                said = {s["context"]: s["status"] for s in reversed(me.ask(f"{API}repos/{repo}/commits/{pull['head']['sha']}/statuses"))}
                good = said.get("gate") == "success"
            except Refused as error:
                if error.code != 404:
                    raise
                good = False
            if not good:
                alert("a change reached the main branch without the gate", repository=repo, commit=commit["sha"], by=(commit.get("author") or {}).get("login") or commit["commit"]["author"]["name"])
        seen.add((repo, commit["sha"], "main"))


def follow_door():
    """Copies the events at the door as they come. The code server's own administrator can't reach this copy."""
    at = DOOR.stat().st_size if DOOR.exists() else 0
    while True:
        try:
            if DOOR.exists() and DOOR.stat().st_size > at:
                with DOOR.open("rb") as log:
                    log.seek(at)
                    text = log.read()
                text = text[:text.rfind(b"\n") + 1]
                at += len(text)
                for line in text.decode(errors="replace").splitlines():
                    look_at_event(line)
        except Exception as error:  # the watch goes on, whatever one line does to it
            alert("the events at the door can't be read", what=type(error).__name__)
        time.sleep(1)


def look_at_event(line):
    event = json.loads(line)
    if event["method"] in ("GET", "HEAD") and not event["path"].endswith("/registration-token"):
        return
    add(EVENTS, **{k: event[k] for k in ("who", "method", "path", "status", "source")})
    if event["status"] < 300:
        for what, kind in KEYS.items():
            if re.search(what, event["path"]):
                alert(kind, who=event["who"] or "nobody", call=f"{event['method']} {event['path']}")


if __name__ == "__main__":
    lock, told, seen, known, on_main, gone, begun = threading.Lock(), {}, set(), set(), set(), set(), False
    me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
    next(renew := fresh())
    for job in (lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], follow_door):
        threading.Thread(target=job, daemon=True).start()
    good = time.time()
    while True:
        try:
            fault = None
            for repo in REPOS:
                for look in (copy_runs, look_at_workflows, look_at_merges):
                    try:
                        look(repo)
                    except Exception as error:   # what one of them can't read keeps the others from nothing
                        fault = error
            if fault:
                raise fault
            good = time.time()
            if not begun:
                begun = True  # what was there at the start is the baseline
                print("the archive is ready", flush=True)
        except Exception as error:
            print("waiting:", type(error).__name__, plain(error)[:200], flush=True)
            if time.time() - good > 60:
                alert("the archive hasn't seen the code server for a minute", since=time.strftime("%H:%M", time.gmtime(good)))
        time.sleep(2)
