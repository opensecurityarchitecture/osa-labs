"""
The critical action workflow. It alone may change who may do what in the key service, and it does so only for a request that

- somebody with the role "request" wrote, and a different person with the role "approve" approved as it stands now
- or a rule allows without a person: locking a few accounts an hour, or putting the last change back as it was.

It reads the approval itself, writes to the oversight zone before it acts, works in stages, and keeps the old values.
"""

import json
import os
import pathlib
import re
import sys
import threading
import time

sys.path.insert(0, "/")
from common import KINDS, ORDER, OVERSIGHT, REPO, WORKFLOW, Caller, Refused, as_text, count, in_force  # noqa: E402
import service  # noqa: E402

ME, STATE = "critical-actions", pathlib.Path("/state")
LOCKS_AN_HOUR, MOST_AT_ONCE, STAGE, PAUSE = 5, 25, 5, 2
# How the people on duty cut off a compromised service. The rules that hold this workflow in sit one level above, where it can't write at all.
OUT_OF_REACH = {"rules/security-operations.hcl", "sign-ins/omar.json"}
ROLES = {"request": ["mei-critical"], "approve": ["ines-critical"], "stop": ["omar"], "recover": ["nia", "sol"], "watch": ["oversight"]}
ISSUER, PEOPLE = (pathlib.Path(p).read_text() for p in ("/lab/identity-root.pem", "/lab/ca.pem"))
me = Caller(service.ID + ".pem", service.ID + ".key", service.BUNDLE, ("workflow", ME))
NAME = re.compile(rf"({'|'.join(KINDS)})/[a-z0-9][a-z0-9-]{{0,60}}\.(hcl|json)|roles\.json|register\.json")  # one spelling for each name


def git(path, method="GET", body=None):
    return me.ask(WORKFLOW + path, method, body)


def record(what, **more):
    """Nothing runs unless the oversight zone has it in writing."""
    me.ask(OVERSIGHT + "records", "POST", {"what": what, **more})


def say(number, text):
    """Tells the people, once."""
    if text not in [c["body"] for c in git(f"{REPO}issues/{number}/comments")]:
        git(f"{REPO}issues/{number}/comments", "POST", {"body": text})


def keep(name, data):
    path = STATE / name
    path.parent.mkdir(exist_ok=True)
    path.with_suffix(".new").write_text(json.dumps(data))
    path.with_suffix(".new").rename(path)


def kept(name, otherwise=None):
    return json.loads((STATE / name).read_text()) if (STATE / name).exists() else otherwise


# One object at a time -------------------------------------------------------------------------------------------------

def apply(path, text):
    kind, name = path.split("/", 1)
    name = name.rsplit(".", 1)[0]
    where = {"rules": "sys/policies/acl/", "sign-ins": "auth/cert/certs/", "database-roles": "database/roles/", "groups": "identity/group/name/", "accounts": "identity/entity/name/"}[kind] + name
    if text is None:
        return me.keys("DELETE", where)
    if kind == "rules":
        return me.keys("POST", where, {"policy": text})
    data = json.loads(text)
    if kind == "sign-ins":
        workload = data["authority"] == "workloads"
        data = {"certificate": ISSUER if workload else PEOPLE, "allowed_uri_sans" if workload else "allowed_common_names": data["who"], "token_policies": data["rules"],
                "token_ttl": data["seconds"], "token_max_ttl": data["seconds"]}
    elif kind == "groups":
        data = {"type": "internal", "policies": data["rules"], "member_group_ids": [me.keys("GET", f"identity/group/name/{g}")["data"]["id"] for g in data["groups"]]}
    elif kind == "accounts":
        me.keys("POST", where, {"disabled": data["locked"]})
        account = me.keys("GET", where)["data"]
        for group in listed_groups():
            got = me.keys("GET", f"identity/group/name/{group}")["data"]
            members = set(got.get("member_entity_ids") or [])
            wanted = members | {account["id"]} if group in data["groups"] else members - {account["id"]}
            if wanted != members:
                me.keys("POST", f"identity/group/name/{group}", {"type": "internal", "policies": got["policies"], "member_group_ids": got.get("member_group_ids") or [], "member_entity_ids": sorted(wanted)})
        return None
    return me.keys("POST", where, data)


def listed_groups():
    try:
        return me.keys("GET", "identity/group/name?list=true")["data"]["keys"]
    except Refused as error:
        if error.code == 404:
            return []
        raise


def set_roles(roles):
    """The people of the request, approve and watch roles, in Gitea. Those who approve can't write, so nobody can slip a line into a request and approve it."""
    wanted = {**{p: "write" for p in roles["request"]}, **{p: "read" for p in roles["approve"] + roles["watch"]}}
    for person in {c["login"] for c in git(f"{REPO}collaborators")} - set(wanted):
        git(f"{REPO}collaborators/{person}", "DELETE")
    for person, right in wanted.items():
        try:
            git(f"users/{person}")
        except Refused:
            git("admin/users", "POST", {"username": person, "email": f"{person}@lab.test", "password": os.urandom(24).hex(), "must_change_password": False})
        git(f"{REPO}collaborators/{person}", "PUT", {"permission": right})
    gate = {"enable_push": False, "enable_merge_whitelist": True, "merge_whitelist_usernames": [ME], "enable_approvals_whitelist": True, "approvals_whitelist_username": roles["approve"] + [ME],
            "required_approvals": 1, "dismiss_stale_approvals": True, "block_on_rejected_reviews": True, "block_admin_merge_override": True}
    if any(rule["rule_name"] == "main" for rule in git(f"{REPO}branch_protections")):
        git(f"{REPO}branch_protections/main", "PATCH", gate)
    else:
        git(f"{REPO}branch_protections", "POST", {"rule_name": "main", **gate})


# One request ----------------------------------------------------------------------------------------------------------

def fault(request, new, roles):
    """Why this request can't be approved by anybody."""
    author = request["user"]["login"]
    if author not in roles["request"]:
        return f"{author} doesn't have the role that asks for changes"
    if held := sorted(set(new) & OUT_OF_REACH):
        return f"{', '.join(held)} belongs to the people on duty, so a change takes two custodians"
    if len(new) > MOST_AT_ONCE:
        return f"{len(new)} objects is over the limit of {MOST_AT_ONCE}. Split the request"
    for path, text in new.items():
        if not NAME.fullmatch(path):
            return f"{path} isn't something this workflow can change"
        if text is None and "/" not in path:
            return f"{path} has to stay"
        if text and path.endswith(".json"):
            try:
                json.loads(text)
            except ValueError:
                return f"{path} isn't readable as JSON"
    if "roles.json" in new:
        wanted, seen = json.loads(new["roles.json"]), {}
        if set(wanted) != set(ROLES) or not all(wanted.values()):
            return "each of the five roles needs somebody"
        for role, people in wanted.items():
            for person in {p.removesuffix("-critical") for p in people}:
                if person in seen:
                    return f"{person} would have the roles {seen[person]} and {role}, and one person can't hold both"
                seen[person] = role
    return None


def by_rule(request, old, new):
    """Requests that need no second person: a few locks an hour, or the exact return to the state before the last change."""
    title = request["title"].split()
    if len(title) == 2 and title[0] == "Undo" and (run := kept(f"runs/{title[1]}.json")):
        if time.time() - run["when"] < 86400 and new == run["old"] and all(old[p] == run["new"][p] for p in new):
            return f"Approved by rule: it puts back what request {title[1]} changed"
    locks = [t for t in kept("locks.json", []) if time.time() - t < 3600]
    if all(p.startswith("accounts/") and old[p] and new[p] and json.loads(new[p]) == {**json.loads(old[p]), "locked": True} for p in new):
        if len(locks) + len(new) <= LOCKS_AN_HOUR:
            keep("locks.json", locks + [time.time()] * len(new))
            return f"Approved by rule: {len(locks) + len(new)} of {LOCKS_AN_HOUR} locks this hour"
        say(request["number"], f"{len(locks)} accounts were locked in the last hour, and the limit is {LOCKS_AN_HOUR}. This request waits for an approval.")
    return None


def approver(request, roles):
    """Who approved this request exactly as it stands. Gitea keeps the same rule, and this doesn't take its word for it."""
    for review in git(f"{REPO}pulls/{request['number']}/reviews?limit=50"):
        who = review["user"]["login"]
        if review["state"] == "APPROVED" and not review["stale"] and not review["dismissed"] and review["commit_id"] == request["head"]["sha"] and who != request["user"]["login"] and who in roles["approve"] + [ME]:
            return who
    return None


def handle(request):
    number, sha = request["number"], request["head"]["sha"]
    roles = json.loads(me.text("roles.json"))
    paths = me.changed(number)
    old, new = ({p: me.text(p, ref) for p in paths} for ref in ("main", sha))
    if why_not := fault(request, new, roles):
        say(number, f"Refused: {why_not}.")
        git(f"{REPO}pulls/{number}", "PATCH", {"state": "closed"})
        return record("refused", request=number, by=request["user"]["login"], why=request["title"], reason=why_not, objects=sorted(new))
    who = approver(request, roles)
    if not who and (rule := by_rule(request, old, new)):
        git(f"{REPO}pulls/{number}/reviews", "POST", {"event": "APPROVED", "commit_id": sha, "body": rule})
        who = ME
    if not who or not request["mergeable"]:
        return None
    about = dict(request=number, by=request["user"]["login"], approved="a rule" if who == ME else who, why=request["title"], objects=sorted(new))
    try:
        me.token = None
        me.keys("GET", "sys/policies/acl/records")
    except Refused:
        return say(number, "Critical actions are frozen, so this waits. Two custodians can lift the freeze.")
    record("started", **about, old=old, new=new)
    run = {"when": time.time(), "about": about, "old": old, "new": new, "done": []}
    keep(f"runs/{number}.json", run)
    keep("now.json", number)
    merge(number, sha)
    gone = [p for p in new if new[p] is None]
    order = sorted(gone, key=lambda p: -ORDER.index(p.split("/")[0])) + sorted((p for p in new if p not in gone and "/" in p), key=lambda p: (ORDER.index(p.split("/")[0]), p))
    try:
        if "roles.json" in new:
            set_roles(json.loads(new["roles.json"]))
        run["done"] += [p for p in new if "/" not in p]
        for start in range(0, len(order), STAGE):
            if start:
                time.sleep(PAUSE)
            for path in order[start:start + STAGE]:
                apply(path, new[path])
                run["done"].append(path)
                keep(f"runs/{number}.json", run)
        close(number, run, "ran")
    except (Refused, OSError) as error:
        close(number, run, "stopped", str(error)[:200])


def close(number, run, end, why=None):
    """Writes down how a run ended: in the oversight zone first, since Gitea may be the part that is down."""
    record(end, **run["about"], done=len(run["done"]), of=len(run["about"]["objects"]), **({"error": why} if why else {}))
    keep("now.json", None)
    say(number, f"It {end}: {len(run['done'])} of {len(run['about']['objects'])} objects changed ({count(run['new'])}).")
    snapshot()


def interrupted():
    """A run that was cut off between its start and its end. It stops there, and a person decides whether to undo it."""
    if number := kept("now.json", None):
        if git(f"{REPO}pulls/{number}")["merged"]:
            close(number, kept(f"runs/{number}.json", None), "stopped", "the workflow was interrupted")
        else:  # nothing has changed yet, so it is handled again from the beginning
            keep("now.json", None)


def merge(number, sha):
    """Takes the request exactly as it was approved. Gitea may still be checking it for conflicts, and then asks to try again."""
    for attempt in range(10):
        try:
            return git(f"{REPO}pulls/{number}/merge", "POST", {"Do": "merge", "head_commit_id": sha, "delete_branch_after_merge": True})
        except Refused as error:
            if error.code != 405 or attempt == 9:
                raise
            time.sleep(0.5)


def snapshot():
    me.ask(OVERSIGHT + "snapshots", "POST", {"files": {p: me.text(p) for p in me.files()}})


# The first start, and every one after it --------------------------------------------------------------------------------

def register():
    today = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 180 * 86400))
    return [{"system": s, "holder": h, "right": r, "owner": "ines", "review": today} for s, h, r in (
        ("keys, root area", "critical-actions", "Changes rules, sign-ins, accounts and database roles, for an approved request"),
        ("keys", "omar", "Removes a sign-in and takes back passwords"),
        ("keys, root area", "omar", "Shuts the workflow out"),
        ("keys, root area", "identity", "Has the root key sign the identity service's own certificate, and signs identities"),
        ("keys, root area", "nia", "With a second custodian, makes a token that may do everything"),
        ("keys, root area", "sol", "With a second custodian, makes a token that may do everything"),
        ("workflow", "critical-actions", "Runs the repository of requests"))]


def prepare():
    """Makes the repository of requests from the last copy in the oversight zone, or from the key service as it is."""
    for _ in range(90):
        try:
            git("user")
            break
        except (Refused, OSError) as error:
            waiting = error
            time.sleep(1)
    else:
        sys.exit(f"the workflow's repository doesn't answer: {waiting}")
    if ME + "/keys" not in [r["full_name"] for r in git("user/repos?limit=50")]:
        last = me.ask(OVERSIGHT + "snapshots").get("files")
        files = last or {"roles.json": as_text(ROLES), "register.json": as_text(register()), **in_force(me, ISSUER)}
        git("user/repos", "POST", {"name": "keys", "private": True, "auto_init": True, "default_branch": "main", "description": "Who may do what in the key service. A change here is a critical action"})
        me.propose("Rebuilt from the copy in the oversight zone" if last else "The key service as it was", {**files, "README.md": "Ask for a change with `critical request`. It runs when somebody else has approved it.\n"}, "first", onto="main")
        first = git(f"{REPO}pulls/1")
        merge(1, first["head"]["sha"])
        record("rebuilt" if last else "began", objects=len(files))
    set_roles(json.loads(me.text("roles.json")))
    snapshot()
    print("the workflow is ready", flush=True)


if __name__ == "__main__":
    renew = service.fresh()
    next(renew)
    threading.Thread(target=lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], daemon=True).start()
    prepare()
    while True:
        try:
            interrupted()
            for request in git(f"{REPO}pulls?state=open&sort=oldest&limit=50"):
                handle(request)
        except (Refused, OSError) as error:
            print("waiting:", error, flush=True)
        time.sleep(1)
