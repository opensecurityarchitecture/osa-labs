"""The API's contract, its code and its tests in SP-058's code server: who proposes, who approves, and what has to pass before a merge. Runs beside the code server, as SP-058's own setup does."""

import sys
from pathlib import Path

sys.path[:0] = ["/sp-058"]
from setup import call, listening, repo, team  # noqa: E402

SEED = Path("/apis")
listening()
for who in ("ana", "ravi", "ines", "api-config"):
    call("POST", "admin/users", {"username": who, "email": f"{who}@osa.test", "password": Path("/proc/sys/kernel/random/uuid").read_text() + "Aa1.", "must_change_password": False}, fine=(409, 422))
call("POST", "orgs", {"username": "apis", "visibility": "limited"}, fine=(409, 422))
team("apis", "builders", ["ana", "ravi", "ines"], {"repo.code": "write", "repo.pulls": "write", "repo.actions": "read"}, repos=False)
team("apis", "program", ["api-config"], {"repo.code": "write", "repo.pulls": "read"}, repos=False)
repo("apis", "orders", {str(p.relative_to(SEED)): p.read_text() for p in sorted(SEED.rglob("*")) if p.is_file() and "__pycache__" not in p.parts})
for name in ("builders", "program"):
    call("PUT", f"teams/{next(t['id'] for t in call('GET', 'orgs/apis/teams') if t['name'] == name)}/repos/apis/orders")
if not call("GET", "repos/apis/orders/branch_protections/main", fine=(404,)):
    call("POST", "repos/apis/orders/branch_protections", {"rule_name": "main", "enable_push": False, "required_approvals": 1, "enable_approvals_whitelist": True, "approvals_whitelist_username": ["ravi", "ines"],
         "enable_status_check": True, "status_check_contexts": ["contract / refusals (pull_request)", "register"], "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True})
print("the contract of the orders API is in apis/orders")
