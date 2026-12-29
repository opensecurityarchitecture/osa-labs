"""The network's rules in SP-058's code server: who proposes, who approves, and what has to pass before a merge. Runs beside the code server, as SP-058's own setup does."""

import json
import sys
from pathlib import Path

sys.path[:0] = ["/sp-058", "/plane"]
from rules import date  # noqa: E402
from setup import call, listening, repo, team  # noqa: E402

NETWORK, files = Path("/network"), {}
for path in sorted(NETWORK.rglob("*.json")):
    text = json.loads(path.read_text())
    if "rules" in text:   # an end date counts from the day the lab was built
        text |= {"rules": [{**rule, "ends": date(rule["ends"])} for rule in text["rules"]]}
        text |= {"log until": date(text["log until"])} if "log until" in text else {}
    files[str(path.relative_to(NETWORK))] = json.dumps(text, indent=2) + "\n"
listening()
for who in ("noor", "nils", "policy"):
    call("POST", "admin/users", {"username": who, "email": f"{who}@osa.test", "password": Path("/proc/sys/kernel/random/uuid").read_text() + "Aa1.", "must_change_password": False}, fine=(409, 422))
call("POST", "orgs", {"username": "network", "visibility": "limited"}, fine=(409, 422))
team("network", "designers", ["noor", "nils"], {"repo.code": "write", "repo.pulls": "write"}, repos=False)
team("network", "policy", ["policy"], {"repo.code": "write", "repo.pulls": "read"}, repos=False)
repo("network", "rules", files)
for name in ("designers", "policy"):
    call("PUT", f"teams/{next(t['id'] for t in call('GET', 'orgs/network/teams') if t['name'] == name)}/repos/network/rules")
if not call("GET", "repos/network/rules/branch_protections/main", fine=(404,)):
    call("POST", "repos/network/rules/branch_protections", {"rule_name": "main", "enable_push": False, "required_approvals": 1, "enable_approvals_whitelist": True, "approvals_whitelist_username": ["noor", "nils"],
         "enable_status_check": True, "status_check_contexts": ["policy"], "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True})
print("the rules are in network/rules")
