"""The shop's website in SP-058's code server: its first version, and a branch rule that waits for a second person and for the build. Runs beside the code server, as SP-058's own setup does."""

import sys
from pathlib import Path

sys.path[:0] = ["/sp-058"]
from setup import call, listening, repo, team  # noqa: E402

SEED = Path("/seed/shopfront")
listening()
for who in ("noor", "deployer"):
    call("POST", "admin/users", {"username": who, "email": f"{who}@osa.test", "password": Path("/proc/sys/kernel/random/uuid").read_text() + "Aa1.", "must_change_password": False}, fine=(409, 422))
team("shop", "deployer", ["deployer"], {"repo.code": "read", "repo.pulls": "read", "repo.issues": "read", "repo.packages": "read"})
repo("shop", "shopfront", {str(p.relative_to(SEED)): p.read_text() for p in sorted(SEED.rglob("*")) if p.is_file() and "__pycache__" not in p.parts})
if not call("GET", "repos/shop/shopfront/branch_protections/main", fine=(404,)):
    call("POST", "repos/shop/shopfront/branch_protections", {"rule_name": "main", "enable_push": False, "required_approvals": 1, "enable_status_check": True,
         "status_check_contexts": ["release / build (pull_request)"], "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True})
print("the shop's website is in shop/shopfront")
