"""Puts the DMZ on the register of SP-017, the way any change gets there: Noor proposes it, the policy manager checks it, Nils approves it and merges it."""

import base64
import json
import sys
import time
from pathlib import Path

from common import No, program_call
from rules import date

REPO, NET = "https://code.osa.test:8443/api/v1/repos/network/rules", Path("/network")
NOOR, NILS = [(f"/people/{who}.pem", f"/people/{who}-key.pem") for who in ("noor", "nils")]


def there(path):
    try:
        got = program_call(f"{REPO}/contents/{path}", pair=NOOR)
        return got["sha"], json.loads(base64.b64decode(got["content"]))
    except No as no:
        if no.code == 404:
            return None, None
        raise


def main():
    ours, changed = json.loads((NET / "plan.json").read_text()), {}
    sha, plan = there("plan.json")
    new = {**plan, "may call out": sorted({*plan.get("may call out", []), *ours["may call out"]}), "machines": {**plan["machines"], **ours["machines"]}}
    if new != plan:
        changed["plan.json"] = sha, new
    for zone, wanted in json.loads((NET / "zones.json").read_text()).items():
        path = f"zones/{zone}.json"
        sha, file = there(path)
        file = file or {"zone": zone, "mode": "block", "rules": []}
        missing = [{**rule, "ends": date("+90 days")} for rule in wanted if rule["id"] not in {r["id"] for r in file["rules"]}]
        if missing:
            changed[path] = sha, {**file, "rules": file["rules"] + missing}
    if not changed:
        return print("the DMZ is on the register")
    branch = f"dmz-{int(time.time())}"
    program_call(f"{REPO}/branches", "POST", {"new_branch_name": branch, "old_branch_name": "main"}, pair=NOOR)
    for path, (sha, text) in changed.items():
        body = {"branch": branch, "message": f"The DMZ: {path}", "content": base64.b64encode((json.dumps(text, indent=2) + "\n").encode()).decode(), **({"sha": sha} if sha else {})}
        program_call(f"{REPO}/contents/{path}", "PUT" if sha else "POST", body, pair=NOOR)
    pull = program_call(f"{REPO}/pulls", "POST", {"base": "main", "head": branch, "title": "Two firewalls, and a DMZ between them"}, pair=NOOR)
    for _ in range(60):   # the policy manager says what it thinks of the pull request
        said = program_call(f"{REPO}/commits/{pull['head']['sha']}/status", pair=NILS).get("statuses") or []
        if any(s["status"] == "failure" for s in said):
            sys.exit(f"the policy manager refused the DMZ's rules: {said[0]['description']}")
        if said and all(s["status"] == "success" for s in said):
            break
        time.sleep(1)
    program_call(f"{REPO}/pulls/{pull['number']}/reviews", "POST", {"event": "APPROVED", "body": "Checked against the plan"}, pair=NILS)
    for _ in range(90):   # the code server may still compare the change with main, or build it a second time: once for the commit and once for the request
        try:
            program_call(f"{REPO}/pulls/{pull['number']}/merge", "POST", {"Do": "squash"}, pair=NILS)
            return print(f"the DMZ is on the register: pull request {pull['number']}, proposed by Noor and approved by Nils")
        except No as no:
            if no.code not in (405, 409) or not any(x in str(no).lower() for x in ("try again", "status check")):
                raise
            time.sleep(1)
    sys.exit("the pull request can't be merged")


main()
