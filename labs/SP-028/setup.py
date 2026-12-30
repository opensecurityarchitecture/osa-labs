"""
What the platform engineer adds to SP-058's code server for this lab: the infrastructure repository, the approved actions, the list that names them by
commit, and a branch rule that waits for the gate. Runs beside the code server, before anybody uses it.
"""

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, "/")
from setup58 import SEED, call, listening, repo, team

PROGRAMS, ACTIONS = ("gate", "tokens", "production", "archive"), "approved-actions"


def files(folder, **words):
    out = {}
    for path in sorted((SEED / folder).rglob("*")):
        if path.is_file():
            text = path.read_text()
            for word, value in words.items():
                text = text.replace(word, value)
            out[str(path.relative_to(SEED / folder))] = text
    return out


def action(name):
    """The approved commit holds the action. The branch then moves on to an empty note, so a call by a name instead of a commit finds nothing."""
    if repo(ACTIONS, name, files(f"actions/{name}")):
        approved = call("GET", f"repos/{ACTIONS}/{name}/branches/main")["commit"]["id"]
        there = call("GET", f"repos/{ACTIONS}/{name}/contents?ref=main")
        call("POST", f"repos/{ACTIONS}/{name}/contents", {"branch": "main", "message": "Call this action by the commit on the approved list", "files": [
            *({"operation": "delete", "path": f["path"], "sha": f["sha"]} for f in there),
            {"operation": "create", "path": "README.md", "content": base64.b64encode(b"Call this action by the full commit on the list in security/actions.\n").decode()}]})
        return approved
    return next(c["sha"] for c in call("GET", f"repos/{ACTIONS}/{name}/commits?sha=main&limit=50") if c["commit"]["message"].startswith("First version"))


if __name__ == "__main__":
    listening()
    for who in ("ines", *PROGRAMS):
        call("POST", "admin/users", {"username": who, "email": f"{who}@osa.test", "password": Path("/proc/sys/kernel/random/uuid").read_text() + "Aa1.", "must_change_password": False}, fine=(409, 422))
    call("POST", "orgs", {"username": ACTIONS, "visibility": "limited"}, fine=(409, 422))
    team("shop", "platform", ["mei"], {"repo.code": "write", "repo.pulls": "write", "repo.actions": "write"})
    team("shop", "service-owners", ["ines"], {"repo.code": "read", "repo.pulls": "write", "repo.issues": "write", "repo.packages": "read"})
    team("shop", "responders", ["omar"], {"repo.code": "read", "repo.actions": "write", "repo.packages": "read"})   # may stop a workflow, and change no code
    team("shop", "gate", ["gate"], {"repo.code": "write", "repo.pulls": "read"})                                      # a status needs this right. The branch rule keeps the gate off main
    team("shop", "readers", ["tokens", "production", "archive"], {f"repo.{what}": "read" for what in ("code", "pulls", "issues", "actions", "packages")})
    team(ACTIONS, "architects", ["noor"], {"repo.code": "write", "repo.pulls": "write"})

    approved = {f"{ACTIONS}/get-role": [action("get-role")]}
    repo("security", "actions", {"actions.json": json.dumps(approved, indent=2) + "\n"})
    if repo("shop", "infrastructure", files("infrastructure", GET_ROLE=approved[f"{ACTIONS}/get-role"][0])):
        call("PATCH", "repos/shop/infrastructure", {"has_actions": True})   # the first version runs nothing, and the code server leaves its schedules out as well. This takes them up
    rule = {"enable_push": False, "required_approvals": 1, "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True, "enable_approvals_whitelist": True,
            "approvals_whitelist_username": ["ana", "ravi", "mei", "ines"], "enable_status_check": True}
    if not call("GET", "repos/security/actions/branch_protections/main", fine=(404,)):  # Noor proposes a change to the list, and Omar reviews it
        call("POST", "repos/security/actions/branch_protections", {"rule_name": "main", **{**rule, "approvals_whitelist_username": ["omar"], "enable_status_check": False}})
    for name, checks in {"shop/infrastructure": ["gate", "check / check (pull_request)"], "shop/price-list": ["gate"]}.items():
        there = call("GET", f"repos/{name}/branch_protections/main", fine=(404,))
        body = {**rule, "status_check_contexts": checks}
        call("PATCH", f"repos/{name}/branch_protections/main", body) if there else call("POST", f"repos/{name}/branch_protections", {"rule_name": "main", **body})
    print("the code server has the infrastructure, the approved actions and a branch rule that waits for the gate")
