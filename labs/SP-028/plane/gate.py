"""
Looks at each proposed change before people do. It reads the workflow files as they would be after the merge, and answers with a status that the branch
rule waits for. An action has to be on the approved list and fixed to a full commit. Some files need the approval of one person in particular, of the commit that would go in: a workflow file the
platform engineer's, and production's settings the service owner's. What the change calls itself makes no difference.
"""

import json
import re
import threading
import time
from pathlib import Path

from common import API, Caller, Refused, fresh, plain

REPOS, FOLDER, LOG = ("shop/price-list", "shop/infrastructure"), ".gitea/workflows/", Path("/evidence/gate.jsonl")
NAME = "gate"
OWNERS = ((FOLDER, "mei", "a workflow file changes, so the platform engineer has to approve"),
          ("settings.json", "ines", "this is a major release: production's settings change, so the service owner has to approve"))
USES = re.compile(r"^[\s-]*[\"']?uses[\"']?\s*:\s*[\"']?([^\s\"'#]+)", re.M)
CALL = re.compile(r"(?:https://code\.lab\.test:844[34]/)?(approved-actions/[a-z0-9-]+)@([0-9a-f]{40})")


def actions(text):
    """What each `uses:` line names. A line this can't read counts against the change: a flow mapping such as `{uses: x}` could hide one."""
    found = USES.findall(text)
    return found, len(re.findall(r"\buses\b", re.sub(r"#.*", "", text))) - len(found)


def faults(repo, sha):
    """Everything wrong with the workflow files at one commit."""
    allowed = json.loads(me.text("security/actions", "actions.json"))
    out = []
    try:
        files = [f["path"] for f in me.ask(f"{API}repos/{repo}/contents/{FOLDER.rstrip('/')}?ref={sha}")]
    except Refused as error:
        if error.code != 404:
            raise
        return out
    for path in files:
        named, unread = actions(me.text(repo, path, sha))
        if unread:
            out.append(f"{path} calls an action in a form that can't be checked")
        for use in named:
            got = CALL.fullmatch(use)
            if not got:
                out.append(f"{use} isn't an approved action at a full commit")
            elif got[2] not in allowed.get(got[1], []):
                out.append(f"{got[1]} at {got[2][:10]} isn't on the list")
    return out


def review(repo, pull):
    """The answer for one proposed change, at the commit it stands at now."""
    sha, wrote = pull["head"]["sha"], pull["user"]["login"]
    wrong = faults(repo, sha)
    if wrong:
        return "failure", wrong[0]
    changed = [f[key] for f in me.ask(f"{API}repos/{repo}/pulls/{pull['number']}/files?limit=50") for key in ("filename", "previous_filename") if f.get(key)]
    needs = [(who, why) for start, who, why in OWNERS if len(changed) >= 50 or any(f.startswith(start) for f in changed)]
    said = {r["user"]["login"] for r in me.ask(f"{API}repos/{repo}/pulls/{pull['number']}/reviews") if r["state"] == "APPROVED" and r["commit_id"] == sha and not r["stale"] and not r["dismissed"]}
    for who, why in needs:
        if who not in said - {wrote}:
            return "pending", why
    return "success", "approved by " + " and ".join(who for who, _ in needs) if needs else "a routine change"


def work():
    for repo in REPOS:
        for pull in me.ask(f"{API}repos/{repo}/pulls?state=open&limit=50"):
            answer = review(repo, pull)
            key = (repo, pull["number"], pull["head"]["sha"])
            if told.get(key) == answer:
                continue
            me.ask(f"{API}repos/{repo}/statuses/{key[2]}", "POST", {"context": NAME, "state": answer[0], "description": answer[1][:140]})
            told[key] = answer
            with LOG.open("a") as log:
                log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "repository": repo, "change": pull["number"], "by": pull["user"]["login"], "commit": key[2], "answer": answer[0], "why": answer[1]}) + "\n")


if __name__ == "__main__":
    told = {}
    me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
    next(renew := fresh())
    threading.Thread(target=lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], daemon=True).start()
    print("the gate is ready", flush=True)
    while True:
        try:
            work()
        except (Refused, OSError, KeyError, ValueError) as error:  # no answer leaves the change waiting, which is the safe side
            print("waiting:", type(error).__name__, plain(error)[:200], flush=True)
        time.sleep(2)
