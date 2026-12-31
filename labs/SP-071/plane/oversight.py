"""
The oversight zone. Nobody with a critical role has a right here.

- It keeps the workflow's records and a copy of its files. The workflow can add to them, and nobody can change or delete them over the network.
- It reads who holds a critical right, by which path, and compares that with the register.
- It reads the logs of the key service and of the workflow's door, and calls the duty analyst.
"""

import json
import os
import pathlib
import re
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, "/")
from common import Caller, Refused, in_force  # noqa: E402
import service  # noqa: E402

ME, OUT = "oversight", pathlib.Path("/evidence")
ISSUER = pathlib.Path("/lab/identity-root.pem").read_text()
me, lock, lately = Caller(service.ID + ".pem", service.ID + ".key", service.BUNDLE, ("cert", ME)), threading.Lock(), {}
# Whoever may write here can reach everything, or take it all away at once
CRITICAL = {"workloads": ["sys/policies/acl/", "sys/mounts", "sys/auth", "sys/leases/revoke-prefix/", "auth/cert/certs/", "auth/token/create", "identity/", "database/roles/", "database/config/"],
            "": ["sys/policies/acl/", "sys/mounts", "sys/auth", "sys/audit", "sys/namespaces", "sys/generate-root-token/", "sys/rekey", "sys/leases/revoke-prefix/", "auth/cert/certs/", "auth/workflow/", "auth/token/create", "identity/",
                 "pki/root/", "signing/"]}
CRITICAL[""] += ["workloads/" + path for path in CRITICAL["workloads"]]
WRITES = {"create", "update", "delete", "sudo", "patch"}


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def add(file, **what):
    with lock, open(OUT / file, "a") as log:
        log.write(json.dumps({"time": now(), **what}) + "\n")


def alert(kind, who, what, **more):
    """A call to the duty analyst. The same thing calls once a minute at most."""
    if time.time() - lately.get((kind, who, what), 0) > 60:
        lately[(kind, who, what)] = time.time()
        add("alerts.jsonl", alert=kind, who=who, what=what, call="the duty analyst", **more)


# Who holds a critical right -------------------------------------------------------------------------------------------

def reach(rule, area):
    """The critical paths this rule can write to. A rule in any other shape than the plain one counts as reaching everything."""
    shape = r'path\s+"([^"]+)"\s*\{\s*capabilities\s*=\s*\[([^\]]*)\]\s*\}'
    rule = re.sub(r"(?m)^\s*#.*$", "", rule)
    if re.sub(shape, "", rule).strip():
        return set(CRITICAL[area])
    blocks = {p: set(re.findall(r'"(\w+)"', c)) for p, c in re.findall(shape, rule)}
    found = set()
    for path, rights in blocks.items():
        if rights & WRITES and "deny" not in rights:
            start = re.split(r"[*+]", path)[0]
            found |= {c for c in CRITICAL[area] if start.startswith(c) or (start != path and c.startswith(start))}
    return found


def holders(files, area):
    """holder: the paths that lead to a critical right, each as a list of steps"""
    rules = {p[6:-4]: reach(t, area) for p, t in files.items() if p.startswith("rules/")}
    rules["root"] = set(CRITICAL[area])
    read = lambda kind: {p.split("/")[1][:-5]: json.loads(t) for p, t in files.items() if p.startswith(kind + "/")}
    groups, found = read("groups"), {}

    def climb(group, steps):
        for rule in groups[group]["rules"]:
            yield steps + [f"group {group}", f"rule {rule}"], rule
        for above in (g for g, d in groups.items() if group in d["groups"]):
            yield from climb(above, steps + [f"group {group}"])

    for name, d in read("sign-ins").items():
        for rule in d["rules"]:
            if rules.get(rule):
                found.setdefault(name, []).append([f"sign-in {name}", f"rule {rule}"])
    for name, d in read("accounts").items():
        for group in d["groups"]:
            for steps, rule in climb(group, [f"account {name}"]):
                if rules.get(rule):
                    found.setdefault(name, []).append(steps)
    for group in groups:  # a group that can use the right, even while it is empty
        for steps, rule in climb(group, []):
            if rules.get(rule):
                found.setdefault(f"group {group}", []).append(steps)
    return found


def root_files():
    out = {}
    for rule in me.keys("GET", "sys/policies/acl?list=true", area="")["data"]["keys"]:
        if rule not in ("root", "default"):
            out[f"rules/{rule}.hcl"] = me.keys("GET", f"sys/policies/acl/{rule}", area="")["data"]["policy"]
    for way in ways_in(""):
        try:
            for name in me.keys("GET", f"auth/{way}/certs?list=true", area="")["data"]["keys"]:
                out[f"sign-ins/{name}.json"] = json.dumps({"rules": me.keys("GET", f"auth/{way}/certs/{name}", area="")["data"]["token_policies"]})
        except Refused as error:
            if error.code != 404:  # 404: a way in with nobody on its list, such as the workflow's during a freeze
                raise
    return out


def ways_in(area):
    """Each kind of sign-in that is switched on. One that isn't by certificate has no place here."""
    on = {path.strip("/"): how["type"] for path, how in me.keys("GET", "sys/auth", area=area)["data"].items()}
    for path, kind in on.items():
        if kind not in ("cert", "token") or (area and kind == "cert" and path != "cert"):
            alert("an unknown way to sign in", path, f"{kind} in {area or 'the root area'}")
    return [path for path, kind in on.items() if kind == "cert"]


def scan(before):
    files = in_force(me, ISSUER)
    ways_in("workloads")
    known = {(r["system"], r["holder"]) for r in json.loads(me.text("register.json"))}
    found = {(system, holder): paths for system, got in (("keys", holders(files, "workloads")), ("keys, root area", holders(root_files(), ""))) for holder, paths in got.items()}
    for (system, holder), paths in found.items():
        if (system, holder) not in known and (system, holder) not in before:
            what = " > ".join(paths[0])
            lately.pop(("new path to a critical right", holder, what), None)  # a path that went and came back calls again, however soon
            alert("new path to a critical right", holder, what, system=system)
    written = {p: me.text(p) or "" for p in me.files() if "/" in p}  # a file can go between the list and the read
    apart = tuple(sorted(p for p in set(written) | set(files) if written.get(p, "").strip() != files.get(p, "").strip()))
    report = {"time": now(), "holders": [{"system": s, "holder": h, "registered": (s, h) in known, "paths": [" > ".join(p) for p in paths]} for (s, h), paths in sorted(found.items())], "not as written": apart}
    (OUT / "paths.new").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "paths.new").rename(OUT / "paths.json")
    return found, apart


def watch_paths():
    before, last, since, seen = {}, (), 0, time.time()
    while True:
        try:
            before, apart = scan(before)
            seen = time.time()
            if apart != last:
                last, since = apart, time.time()
            elif apart and time.time() - since > 15:  # longer than a run takes between two stages
                alert("the key service isn't as written", "unknown", ", ".join(apart)[:200])
        except Exception as error:  # whatever goes wrong, the watch goes on, and a watch that sees nothing says so
            print("scan:", type(error).__name__, error, flush=True)
            if time.time() - seen > 60:
                alert("the rules haven't been read for a minute", "unknown", type(error).__name__)
                seen = time.time()
        time.sleep(5)


# What the logs say ----------------------------------------------------------------------------------------------------

def follow(path):
    while not os.path.exists(path):
        time.sleep(1)
    with open(path) as log:
        log.seek(0, 2)
        while True:
            line = log.readline()
            if line.endswith("\n"):
                yield line
            else:
                time.sleep(0.5)


def look_at_keys(e):
    request = e.get("request", {})
    area, path, how = (request.get("namespace") or {}).get("path", "").strip("/"), request.get("path", ""), request.get("operation")
    if e["type"] != "response" or how not in ("create", "update", "delete", "patch") or not any(path.startswith(c) for c in CRITICAL.get(area, [])):
        return
    who, where = (e.get("auth") or {}).get("display_name", "nobody").split("cert-")[-1] or "nobody", f"{how} {area + '/' if area else ''}{path}"
    if "denied" in str(e.get("error", "")) or "denied" in str((request.get("data") or "")):
        alert("a critical action was refused", who, where)
    elif who not in ("critical-actions", "identity") and not e.get("error"):
        alert("a critical right was used outside the workflow", who, where)


def look_at_door(e):
    if e["status"] in (400, 401, 403) and e["who"] not in ("critical-actions", ME):
        alert("the workflow turned somebody away", e["who"] or e["subject"] or "no certificate", f"{e['method']} {e['path']}"[:120], source=e["source"])


def watch(path, look):
    """One line that can't be read is an alert, and the watch goes on."""
    for line in follow(path):
        try:
            look(json.loads(line))
        except Exception as error:
            alert("a line in the log can't be read", "unknown", f"{path}: {type(error).__name__}")


# The records ----------------------------------------------------------------------------------------------------------

class Archive(BaseHTTPRequestHandler):
    def answer(self):
        caller = next((v for k, v in self.connection.getpeercert().get("subjectAltName", ()) if k == "URI"), "nobody").removeprefix("spiffe://osa.test/")
        what, code, body = f"{self.command} {self.path}", 200, {}
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "{}")
        copies = sorted((OUT / "copies").glob("*.json"))
        if caller != "critical-actions" or what not in ("POST /records", "POST /snapshots", "GET /snapshots"):
            code, body = 403, {"refused": what}
            alert("somebody tried to reach the records", caller, what)
        elif what == "POST /records":
            add("records.jsonl", **data)
        elif what == "GET /snapshots":
            body = json.loads(copies[-1].read_text()) if copies else {}
        elif not copies or json.loads(copies[-1].read_text())["files"] != data["files"]:
            with open(OUT / f"copies/{len(copies) + 1:05}.json", "x") as copy:  # a new file each time. An old one is never opened for writing
                copy.write(json.dumps({"time": now(), "files": data["files"]}))
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = answer

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    (OUT / "copies").mkdir(exist_ok=True)
    service.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    service.context.verify_mode, service.context.minimum_version = ssl.CERT_REQUIRED, ssl.TLSVersion.TLSv1_3
    service.note = lambda **what: alert("somebody without an identity called", what["source"], str(what["result"])[:80])
    renew = service.fresh(service.context)
    next(renew)
    for job in (watch_paths, lambda: watch("/keys-log/audit.log", look_at_keys), lambda: watch("/door-log/door.jsonl", look_at_door), lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)]):
        threading.Thread(target=job, daemon=True).start()
    print("the oversight zone is watching", flush=True)
    service.Server(("", 8443), Archive).serve_forever()
