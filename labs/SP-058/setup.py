"""
What the platform engineer sets up once in the code server: the people, who may do what, the rules for the main branches, and the first files.
Runs beside the code server, before anybody can sign in from elsewhere.
"""

import base64
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

API, SEED = "http://127.0.0.1:3000/api/v1/", Path("/seed")


def call(method, path, body=None, fine=()):
    request = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"X-WEBAUTH-USER": "setup", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            return json.loads(answer.read() or "{}")
    except urllib.error.HTTPError as error:
        if error.code in fine:
            return None
        sys.exit(f"{method} {path}: {error.code} {error.read().decode()[:300]}")


def listening():
    """The code server makes accounts a moment before it answers calls."""
    for _ in range(120):
        try:
            return urllib.request.urlopen(API.replace("api/v1/", "api/healthz"), timeout=5).close()
        except OSError:
            time.sleep(0.5)
    sys.exit("the code server didn't start: docker logs osa-sp-058-code-1")


def team(org, name, people, units, repos=True):
    made = {t["name"]: t["id"] for t in call("GET", f"orgs/{org}/teams")}
    ident = made.get(name) or call("POST", f"orgs/{org}/teams", {"name": name, "units_map": units, "permission": "read", "includes_all_repositories": repos, "can_create_org_repo": False})["id"]
    for who in people:
        call("PUT", f"teams/{ident}/members/{who}")


def repo(org, name, files):
    if call("GET", f"repos/{org}/{name}", fine=(404,)):
        return False
    call("POST", f"orgs/{org}/repos", {"name": name, "auto_init": not files, "default_branch": "main", "private": False})
    if files:
        call("POST", f"repos/{org}/{name}/contents", {"branch": "main", "message": "First version [skip ci]", "files": [{"operation": "create", "path": p, "content": base64.b64encode(t.encode()).decode()} for p, t in files.items()]})
    return True


if __name__ == "__main__":
    listening()
    for who in ("ana", "ravi", "mei", "omar", "noor", "intake", "release-signer", "till"):
        call("POST", "admin/users", {"username": who, "email": f"{who}@lab.test", "password": Path("/proc/sys/kernel/random/uuid").read_text() + "Aa1.", "must_change_password": False}, fine=(409, 422))
    for org in ("shop", "security", "approved"):
        call("POST", "orgs", {"username": org, "visibility": "limited"}, fine=(409, 422))  # limited: whoever is signed in can read
    team("shop", "developers", ["ana", "ravi"], {"repo.code": "write", "repo.pulls": "write", "repo.issues": "write", "repo.actions": "read", "repo.packages": "read"})
    team("shop", "signer", ["release-signer"], {"repo.code": "read", "repo.actions": "read", "repo.packages": "write"})
    team("security", "architects", ["noor"], {"repo.code": "write", "repo.pulls": "write"})
    team("security", "operations", ["omar"], {"repo.code": "write", "repo.pulls": "write"})
    team("approved", "intake", ["intake"], {"repo.packages": "write"})
    team("approved", "operations", ["omar"], {"repo.packages": "admin"})
    seed = {str(p.relative_to(SEED / "price-list")): p.read_text() for p in (SEED / "price-list").rglob("*") if p.is_file()}
    repo("shop", "price-list", seed)
    repo("shop", "releases", {"README.md": "# Releases\n\nOne issue for each release. Whoever approves it says so there.\n"})
    repo("security", "rules", {"rules.json": Path("/rules.json").read_text(), "denied.json": "{}\n"})
    for name, more in {"shop/price-list": {}, "security/rules": {"enable_approvals_whitelist": True, "approvals_whitelist_username": ["omar"], "unprotected_file_patterns": "denied.json"}}.items():
        if not call("GET", f"repos/{name}/branch_protections/main", fine=(404,)):
            call("POST", f"repos/{name}/branch_protections", {"rule_name": "main", "enable_push": False, "required_approvals": 1, "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True, **more})
    print("the code server has its people, its rules and its first program")
