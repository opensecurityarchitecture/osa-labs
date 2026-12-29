"""The rule repository in SP-058's code server: who proposes, who approves, and what has to pass before a merge. Runs beside the code server, as SP-058's own setup does."""

import sys
from pathlib import Path

sys.path.insert(0, "/sp-058")
from setup import call, listening, repo, team  # noqa: E402

RULES = Path("/detections")
listening()
for who in ("yara", "grace", "rules-pipeline"):
    call("POST", "admin/users", {"username": who, "email": f"{who}@osa.test", "password": Path("/proc/sys/kernel/random/uuid").read_text() + "Aa1.", "must_change_password": False}, fine=(409, 422))
team("security", "detections", ["yara", "omar"], {"repo.code": "write", "repo.pulls": "write"}, repos=False)
team("security", "rules-pipeline", ["rules-pipeline"], {"repo.code": "write", "repo.pulls": "read"}, repos=False)
repo("security", "detections", {str(p.relative_to(RULES)): p.read_text() for p in sorted(RULES.rglob("*")) if p.is_file() and p.name != "attack.sh"})
for name in ("detections", "rules-pipeline"):
    call("PUT", f"teams/{next(t['id'] for t in call('GET', 'orgs/security/teams') if t['name'] == name)}/repos/security/detections")
if not call("GET", "repos/security/detections/branch_protections/main", fine=(404,)):
    call("POST", "repos/security/detections/branch_protections", {"rule_name": "main", "enable_push": False, "required_approvals": 1, "enable_approvals_whitelist": True, "approvals_whitelist_username": ["yara", "omar"],
         "enable_status_check": True, "status_check_contexts": ["rules-pipeline"], "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True})
print("the rules are in security/detections")
