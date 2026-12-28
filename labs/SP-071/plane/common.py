"""What the workflow, the oversight zone and the critical workstation share: calls over mutual TLS, and how a change is written."""

import base64
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

KEYS, WORKFLOW, OVERSIGHT = "https://keys.lab.test:8200/v1/", "https://critical.lab.test:8443/api/v1/", "https://oversight.lab.test:8443/"
REPO = "repos/critical-actions/keys/"
KINDS = {"rules": "rule", "sign-ins": "sign-in", "database-roles": "database role", "groups": "group", "accounts": "account"}


class Refused(Exception):
    def __init__(self, code, text):
        super().__init__(f"{code} {text}")
        self.code, self.text = code, text


class Caller:
    """One identity: a certificate and its key, read again for each call because a workload's changes every few minutes."""

    def __init__(self, cert, key, trust, sign_in=None):
        self.cert, self.key, self.trust, self.sign_in, self.token = cert, key, trust, sign_in, None

    def ask(self, url, method="GET", body=None, headers=None, raw=False):
        context = ssl.create_default_context(cafile="/lab/ca.pem")
        if self.trust:
            context.load_verify_locations(self.trust)
        context.load_cert_chain(self.cert, self.key)
        request = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(request, context=context, timeout=15) as answer:
                text = answer.read().decode()
                return text if raw else json.loads(text or "{}")
        except urllib.error.HTTPError as error:
            raise Refused(error.code, error.read().decode()[:400]) from None

    def keys(self, method, path, body=None, area="workloads"):
        """The key service, with a token that is asked for again when it has run out."""
        for attempt in (1, 2):
            if not self.token:
                way, name = self.sign_in
                self.token = self.ask(f"{KEYS}auth/{way}/login", "POST", {"name": name})["auth"]["client_token"]
            try:
                return self.ask(KEYS + path, method, body, {"X-Vault-Namespace": area, "X-Vault-Token": self.token})
            except Refused as error:
                if error.code != 403 or attempt == 2:
                    raise
                self.token = None

    # The workflow's record of requests, which is a repository in Gitea
    def files(self, ref="main"):
        """Every file at one moment: path to its fingerprint."""
        return {f["path"]: f["sha"] for f in self.ask(f"{WORKFLOW}{REPO}git/trees/{ref}?recursive=true&per_page=1000")["tree"] if f["type"] == "blob"}

    def text(self, path, ref="main"):
        try:
            return self.ask(f"{WORKFLOW}{REPO}raw/{urllib.parse.quote(path)}?ref={ref}", raw=True)
        except Refused as error:
            if error.code == 404:
                return None
            raise

    def changed(self, number):
        """The paths a request touches, and how."""
        out, page = {}, 1
        while more := self.ask(f"{WORKFLOW}{REPO}pulls/{number}/files?limit=50&page={page}"):
            for f in more:
                out[f["filename"]] = f["status"]
                if f["status"] == "renamed":  # one file goes and another comes
                    out[f["filename"]], out[f["previous_filename"]] = "added", "deleted"
            page += 1
            if len(more) < 50:
                break
        return out

    def propose(self, why, changes, branch, onto="main"):
        """Writes a request. changes: path to its new text, or None to delete it."""
        there = self.files(onto)
        files = []
        for path, text in changes.items():
            if text is None and path not in there:
                raise SystemExit(f"{path} doesn't exist, so there is nothing to delete")
            operation = "delete" if text is None else "update" if path in there else "create"
            files.append({"operation": operation, "path": path, **({"sha": there[path]} if path in there else {}), **({"content": base64.b64encode(text.encode()).decode()} if text is not None else {})})
        self.ask(f"{WORKFLOW}{REPO}contents", "POST", {"branch": onto, **({"new_branch": branch} if onto == "main" else {}), "message": why, "files": files})
        return self.ask(f"{WORKFLOW}{REPO}pulls", "POST", {"title": why, "head": branch, "base": "main"})["number"] if onto == "main" else None


def count(paths):
    """3 accounts, 1 rule"""
    kinds = {}
    for path in paths:
        kind = KINDS.get(path.split("/")[0], "list of the plane itself")
        kinds[kind] = kinds.get(kind, 0) + 1
    return ", ".join(f"{n} {kind if n == 1 else kind.replace('list', 'lists') if ' of ' in kind else kind + 's'}" for kind, n in sorted(kinds.items()))


ORDER = list(KINDS)  # a group can name a rule that exists, and an account a group


def as_text(data):
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def in_force(caller, issuer):
    """The key service as files: who may do what in the workloads' area, right now."""
    def listed(path):
        try:
            return caller.keys("GET", path + "?list=true")["data"]["keys"]
        except Refused as error:
            if error.code == 404:
                return []
            raise

    def read(path):
        return caller.keys("GET", path)["data"]

    out = {}
    for rule in listed("sys/policies/acl"):
        if rule not in ("root", "default"):
            out[f"rules/{rule}.hcl"] = read(f"sys/policies/acl/{rule}")["policy"].strip() + "\n"
    for sign_in in listed("auth/cert/certs"):
        got = read(f"auth/cert/certs/{sign_in}")
        out[f"sign-ins/{sign_in}.json"] = as_text({"authority": "workloads" if got["certificate"].strip() == issuer.strip() else "people",
                                                   "who": (got.get("allowed_common_names") or []) + (got.get("allowed_uri_sans") or []), "rules": got["token_policies"], "seconds": got["token_ttl"]})
    for role in listed("database/roles"):
        got = read(f"database/roles/{role}")
        out[f"database-roles/{role}.json"] = as_text({k: got[k] for k in ("db_name", "default_ttl", "max_ttl", "creation_statements", "revocation_statements")})
    groups = {g: read(f"identity/group/name/{g}") for g in listed("identity/group/name")}
    names = {g["id"]: n for n, g in groups.items()}
    for group, got in groups.items():
        out[f"groups/{group}.json"] = as_text({"rules": sorted(got["policies"] or []), "groups": sorted(names[i] for i in got.get("member_group_ids") or [])})
    for account in listed("identity/entity/name"):
        got = read(f"identity/entity/name/{account}")
        if not got.get("aliases"):  # a sign-in makes an account of its own, and is listed as a sign-in
            out[f"accounts/{account}.json"] = as_text({"groups": sorted(names[i] for i in got.get("direct_group_ids") or []), "locked": got["disabled"]})
    return out
