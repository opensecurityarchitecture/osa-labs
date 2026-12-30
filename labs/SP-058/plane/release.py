#!/usr/bin/env python3
"""
The command at each desk. It signs in with your own certificate.

    release fetch greeting 1.4.0        ask for a package from outside. The rules decide
    release update till-printer 2.3     ask for a supplier's update
    release propose "why" file=text     write a change to the price list and ask for a review. @file reads the text from a file
    release propose "why" greeting==1.4.0    the same, for the lock file: this version, with the checksum that our registry has
    release review last                 approve somebody else's change, and let it in
    release wait                        wait until the last change is built and signed
    release list                        the releases, who signed them and who approved them
    release approve 1.3                 approve a release that somebody else wrote. `last` is the newest one
    release run 1.3                     ask the till to run a release
    release now                         which release the till runs, and the components in it
    release contains greeting [1.4.0]   which releases have this component
    release flaws                       hold today's advisories against every release
    release block greeting 1.4.0 "why"  block a component, and list every install of it
    release unblock greeting 1.4.0      take it off that list again
    release allow greeting 1.5.0 "why"  the architect: ask for an exception, so that a version may come in before its seven days are over
    release disallow greeting 1.5.0     the architect: ask for the end of that exception
    release agree                       security operations: put the architect's last request into force, as the second person

`release --of shopfront …` does the same for another program. contains, flaws and block look at every program.
"""

import base64
import json
import os
import re
import sys
import time
import urllib.parse

from common import API, CODE, Caller, Refused, plain, title

me = Caller("/me.pem", "/me-key.pem")
PROGRAM = sys.argv.pop(2) if sys.argv[1:2] == ["--of"] and sys.argv[2:] else os.environ.get("PROGRAM", "price-list")   # a desk may name its own
if sys.argv[1:2] == ["--of"]:
    sys.argv.pop(1)
REPO, INTAKE = f"shop/{PROGRAM}", "https://intake.osa.test:8443/"
RUNS = os.environ.get("RUNS_AT", "https://till.osa.test:8443/")   # who checks a release and starts it. A desk for another program names its own


def number(version):
    return [int(x) if x.isdigit() else 0 for x in version.split(".")]


def versions(program=None):
    return sorted({v for n, v in me.packages("shop") if n == (program or PROGRAM)}, key=number)


def file(version, name, program=None):
    try:
        return me.send(f"{CODE}api/packages/shop/generic/{program or PROGRAM}/{version}/{name}")
    except Refused as error:
        if error.code == 404:
            return None
        raise


def commit_of(version):
    signed = file(version, "provenance.sig.json")
    if not signed:
        raise SystemExit(f"release {version} has no signature yet")
    made = json.loads(base64.b64decode(json.loads(signed)["dsseEnvelope"]["payload"]))["predicate"]
    return made["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"]


def newest(version):
    if version != "last":
        return version
    if not (made := versions()):
        raise SystemExit("no release is signed yet. `release wait` waits for one")
    return made[-1]


def parts():
    """Every signed release of every program, with the components in its parts list."""
    for program, version in sorted(set(me.packages("shop")), key=lambda x: (x[0], number(x[1]))):
        listed = file(version, "sbom.json", program)
        if listed:
            yield title(program, version).lower(), [(c["name"].lower().replace("_", "-"), c.get("version", "")) for c in json.loads(listed).get("components", []) if c.get("purl", "").startswith("pkg:pypi/")]


def fetch(kind, name, version):
    got = me.ask(INTAKE, "POST", {"kind": kind, "name": name, "version": version})
    print(f"{got['answer']}: {name} {version}" + (f", {got['why']}" if "why" in got else f", sha256 {got['sha256'][:16]}"))
    return got["answer"] == "approved"


def propose(why, *changes):
    branch = f"change-{time.time_ns()}"
    files = [{"operation": "create", "path": f"changes/{branch}.md", "content": base64.b64encode(f"{why}\n".encode()).decode()}]
    for change in changes:
        if pin := re.fullmatch(r"([a-z0-9-]+)==([0-9.]+)", change):
            change = f"requirements.lock={change} --hash=sha256:{me.ask(f'{API}packages/approved/pypi/{pin[1]}/{pin[2]}/files')[0]['sha256']}\n"
        path, text = change.split("=", 1)
        text = open(text[1:]).read() if text.startswith("@") else text.replace("\\n", "\n")
        try:
            there = me.ask(f"{API}repos/{REPO}/contents/{urllib.parse.quote(path)}?ref=main")["sha"]
        except Refused:
            there = None
        files.append({"operation": "update" if there else "create", "path": path, "content": base64.b64encode(text.encode()).decode(), **({"sha": there} if there else {})})
    me.ask(f"{API}repos/{REPO}/contents", "POST", {"branch": "main", "new_branch": branch, "message": why, "files": files})
    print(f"change {me.ask(f'{API}repos/{REPO}/pulls', 'POST', {'title': why, 'head': branch, 'base': 'main'})['number']} is waiting for a review: {why}")


def review(which, repo=REPO, then=". The build starts now"):
    if which == "last":
        waiting = me.ask(f"{API}repos/{repo}/pulls?state=open&sort=recentupdate&limit=1")
        if not waiting:
            raise SystemExit("no change is waiting")
        which = waiting[0]["number"]
    pull = me.ask(f"{API}repos/{repo}/pulls/{which}")
    me.ask(f"{API}repos/{repo}/pulls/{which}/reviews", "POST", {"event": "APPROVED", "commit_id": pull["head"]["sha"], "body": ""})
    for _ in range(180):  # the code server may still be looking for conflicts, and a build or a gate may have to answer first
        try:
            me.ask(f"{API}repos/{repo}/pulls/{which}/merge", "POST", {"Do": "merge", "head_commit_id": pull["head"]["sha"]})
            break
        except Refused as error:
            if error.code not in (405, 409) or not re.search("try again|status check", error.text.lower()):
                raise
            failed = [s for s in me.ask(f"{API}repos/{repo}/commits/{pull['head']['sha']}/status").get("statuses") or [] if s["status"] in ("failure", "error")]
            if failed:
                raise SystemExit(f"change {which} stays out: {failed[0]['context']} says {failed[0]['description'] or 'no'}") from None
            time.sleep(0.5)
    else:
        raise SystemExit(f"change {which} stays out: a check hasn't answered in 90 seconds")
    print(f"change {which} by {pull['user']['login']} is in: {pull['title']}{then}")


def wait():
    """Follows the last change on the main branch: its build, and then the signer."""
    head = me.ask(f"{API}repos/{REPO}/git/refs/heads/main")   # right after a merge, the newest build can still be the one before
    head = (head[0] if isinstance(head, list) else head)["object"]["sha"]
    for _ in range(90):
        run = next((r for r in me.ask(f"{API}repos/{REPO}/actions/runs?event=push&branch=main&limit=10")["workflow_runs"] if r["head_sha"] == head), None)
        if run and run["status"] == "completed":
            version = f"1.{run['run_number']}"
            if run["conclusion"] != "success":
                raise SystemExit(f"the build of {run['display_title']!r} failed, so there is no release {version}")
            if file(version, "provenance.sig.json"):
                print(f"release {version} is built and signed")
                return
        time.sleep(1)
    raise SystemExit("nothing was signed in 90 seconds. Look at: docker logs osa-sp-058-signer-1")


def approve(version):
    version = newest(version)
    commit, name = commit_of(version), title(PROGRAM, version)
    there = [i["number"] for i in me.ask(f"{API}repos/shop/releases/issues?state=all&limit=50") if i["title"] == name]
    issue = there[0] if there else me.ask(f"{API}repos/shop/releases/issues", "POST", {"title": name, "body": f"Built from commit {commit}"})["number"]
    me.ask(f"{API}repos/shop/releases/issues/{issue}/comments", "POST", {"body": f"approve {commit}"})
    print(f"your approval of release {version} is written down. Whoever runs it decides whether it counts")


def run(version):
    got = json.loads(me.send(RUNS, "POST", newest(version).encode()))
    print(f"{got['answer']}: release {got['release']}" + (f", {got['why']}" if "why" in got else f", approved by {got['approved_by']}. It says: {got['says']}"))


def now():
    runs = me.ask(RUNS)
    if not runs["release"]:
        raise SystemExit("nothing runs yet")
    has = next((listed for name, listed in parts() if name == title(PROGRAM, runs["release"]).lower()), [])
    print(f"release {runs['release']} runs, approved by {runs['approved_by']}. It has {', '.join(f'{n} {v}' for n, v in has) or 'no component from outside'}")


def listing():
    said = {i["title"]: [c["user"]["login"] for c in me.ask(f"{API}repos/shop/releases/issues/{i['number']}/comments")] for i in me.ask(f"{API}repos/shop/releases/issues?state=all&limit=50")}
    for version in versions():
        print(f"{version:<6} {'signed' if file(version, 'provenance.sig.json') else 'not signed':<11} approved by: {', '.join(said.get(title(PROGRAM, version), [])) or 'nobody'}")


def contains(name, version=None):
    start, found, looked = time.time(), [], 0
    for release, listed in parts():
        looked += 1
        found += [f"{release} has {n} {v}" for n, v in listed if n == name and version in (None, v)]
    print("\n".join(found) or f"no release has {name} {version or ''}".strip())
    print(f"{looked} parts lists read in {time.time() - start:.1f} s")
    return found


def flaws():
    for flaw in me.ask(INTAKE + "advisories"):
        print(f"{flaw['id']}: {flaw['component']} {', '.join(flaw['versions'])}{', under attack now' if flaw['exploited'] else ''}{', mended in ' + flaw['mended'] if 'mended' in flaw else ''}")
        for version in flaw["versions"]:
            contains(flaw["component"], version)


def block(name, version, why="blocked"):
    """The checksum goes on the list that the intake reads, and the package leaves the registry."""
    row = next((f for f in me.ask(f"{API}packages/approved/pypi/{name}/{version}/files")), None)
    if not row:
        raise SystemExit("the registry doesn't have it")
    at = me.ask(f"{API}repos/security/rules/contents/denied.json?ref=main")
    denied = json.loads(base64.b64decode(at["content"]))
    denied[row["sha256"]] = f"{name} {version}: {plain(why)}"
    me.ask(f"{API}repos/security/rules/contents/denied.json", "PUT", {"branch": "main", "sha": at["sha"], "message": f"Block {name} {version}", "content": base64.b64encode((json.dumps(denied, indent=2) + "\n").encode()).decode()})
    me.send(f"{API}packages/approved/pypi/{name}/{version}", "DELETE")
    print(f"{name} {version} is blocked, by its checksum {row['sha256'][:16]}")
    contains(name, version)


def unblock(name, version):
    at = me.ask(f"{API}repos/security/rules/contents/denied.json?ref=main")
    denied = json.loads(base64.b64decode(at["content"]))
    left = {k: v for k, v in denied.items() if not v.startswith(f"{name} {version}: ")}
    if left == denied:
        return print(f"{name} {version} isn't blocked")
    me.ask(f"{API}repos/security/rules/contents/denied.json", "PUT", {"branch": "main", "sha": at["sha"], "message": f"Unblock {name} {version}", "content": base64.b64encode((json.dumps(left, indent=2) + "\n").encode()).decode()})
    print(f"{name} {version} is off the list, and may be asked for again")


def early(name, version, why=None):
    """An exception is for one version, with its reason. The architect asks for it, and security operations puts it into force: neither can do it alone."""
    at, one = me.ask(f"{API}repos/security/rules/contents/rules.json?ref=main"), f"{name} {version}"
    law = json.loads(base64.b64decode(at["content"]))
    if (one in law["early"]) == bool(why):
        return print(f"{one} {'has its exception' if why else 'has no exception'} already")
    if why:
        law["early"][one] = plain(why)
    else:
        del law["early"][one]
    branch, says = f"rule-{time.time_ns()}", f"{one} may come in early: {plain(why)}" if why else f"the exception for {one} ends"
    me.ask(f"{API}repos/security/rules/contents/rules.json", "PUT", {"branch": "main", "new_branch": branch, "sha": at["sha"], "message": says, "content": base64.b64encode((json.dumps(law, indent=2) + "\n").encode()).decode()})
    print(f"rule {me.ask(f'{API}repos/security/rules/pulls', 'POST', {'title': says, 'head': branch, 'base': 'main'})['number']} is waiting for security operations: {says}")


COMMANDS = {"fetch": lambda n, v: fetch("package", n, v), "update": lambda n, v: fetch("update", n, v), "propose": propose, "review": review, "wait": wait, "list": listing, "approve": approve,
            "run": run, "contains": contains, "flaws": flaws, "block": block,
            "now": now, "unblock": unblock, "allow": lambda name, version, why: early(name, version, why), "disallow": lambda name, version: early(name, version), "agree": lambda: review("last", "security/rules", ", and in force")}
if __name__ == "__main__":
    if sys.argv[1:2] == [] or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__.strip())
    try:
        COMMANDS[sys.argv[1]](*sys.argv[2:])
    except Refused as error:
        try:
            reason = json.loads(error.text)["message"]
        except (ValueError, KeyError, TypeError):
            reason = error.text
        sys.exit(f"refused: {error.code} {plain(reason)[:240]}")
    except OSError as error:
        sys.exit(f"no answer: {getattr(error, 'reason', error)}. The network may not allow this from your desk")
    except TypeError:
        sys.exit(__doc__.strip())
