"""The settings of the sign-in service in SP-058's code server: who proposes, who approves, and what has to pass before a merge. Runs beside the code server, as SP-058's own setup does."""

import json
import sys
from pathlib import Path

sys.path[:0] = ["/sp-058"]
from setup import call, listening, repo, team  # noqa: E402

settings = json.loads(Path("/settings/applications.json").read_text())
for name, app in settings["applications"].items():   # the public key of each application, made when the lab was built
    app["key"] = "".join(x for x in Path(f"/public/{name}.pub").read_text().splitlines() if "-" not in x[:1])
for name, partner in settings["partners"].items():
    partner["key"] = "".join(x for x in Path(f"/partners/{name}.pub").read_text().splitlines() if "-" not in x[:1])
listening()
for who in ("idris", "noor", "ines", "signin-config"):
    call("POST", "admin/users", {"username": who, "email": f"{who}@osa.test", "password": Path("/proc/sys/kernel/random/uuid").read_text() + "Aa1.", "must_change_password": False}, fine=(409, 422))
call("POST", "orgs", {"username": "identity", "visibility": "limited"}, fine=(409, 422))
team("identity", "administrators", ["idris", "noor", "ines"], {"repo.code": "write", "repo.pulls": "write"}, repos=False)
team("identity", "program", ["signin-config"], {"repo.code": "write", "repo.pulls": "read"}, repos=False)
repo("identity", "settings", {"applications.json": json.dumps(settings, indent=2) + "\n"})
for name in ("administrators", "program"):
    call("PUT", f"teams/{next(t['id'] for t in call('GET', 'orgs/identity/teams') if t['name'] == name)}/repos/identity/settings")
if not call("GET", "repos/identity/settings/branch_protections/main", fine=(404,)):
    call("POST", "repos/identity/settings/branch_protections", {"rule_name": "main", "enable_push": False, "required_approvals": 1, "enable_approvals_whitelist": True, "approvals_whitelist_username": ["idris", "noor"],
         "enable_status_check": True, "status_check_contexts": ["settings"], "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True})
print("the settings of the sign-in service are in identity/settings")
