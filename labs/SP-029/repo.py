"""The access policy, its rules and its tests in SP-058's code server: who proposes, who approves, and what has to pass before a merge. Runs beside the code server, as SP-058's own setup does."""

import sys
from pathlib import Path

sys.path[:0] = ["/sp-058"]
from setup import call, listening, repo, team  # noqa: E402

SEED, OWNERS = Path("/policy"), ("noor", "ines", "mei")
listening()
for who in (*OWNERS, "decision-point"):
    call("POST", "admin/users", {"username": who, "email": f"{who}@osa.test", "password": Path("/proc/sys/kernel/random/uuid").read_text() + "Aa1.", "must_change_password": False}, fine=(409, 422))
call("POST", "orgs", {"username": "access", "visibility": "limited"}, fine=(409, 422))
team("access", "owners-of-applications", list(OWNERS), {"repo.code": "write", "repo.pulls": "write", "repo.actions": "read"}, repos=False)
team("access", "program", ["decision-point"], {"repo.code": "write", "repo.pulls": "read"}, repos=False)
repo("access", "policy", {str(p.relative_to(SEED)): p.read_text() for p in sorted(SEED.rglob("*")) if p.is_file() and "__pycache__" not in p.parts})
for name in ("owners-of-applications", "program"):
    call("PUT", f"teams/{next(t['id'] for t in call('GET', 'orgs/access/teams') if t['name'] == name)}/repos/access/policy")
if not call("GET", "repos/access/policy/branch_protections/main", fine=(404,)):
    call("POST", "repos/access/policy/branch_protections", {"rule_name": "main", "enable_push": False, "required_approvals": 1, "enable_approvals_whitelist": True, "approvals_whitelist_username": list(OWNERS),
         "enable_status_check": True, "status_check_contexts": ["policy / tests (pull_request)", "decision point"], "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True})
print("the access policy is in access/policy")
