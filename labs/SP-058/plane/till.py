"""
The running system: a till that shows prices. Before it runs a release it checks four things itself: the signature, the builder, the repository
the code came from, and an approval by somebody who didn't write the change. Whatever fails, the version that runs keeps running.
"""

import base64
import json
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from common import API, CODE, Caller, Refused, fresh, person, plain, title

RULES = {"builder": "spiffe://osa.test/builder", "repository": "shop/price-list", "ref": "refs/heads/main"}
LOG, STATE = Path("/evidence/till.jsonl"), Path("/state")


class No(Exception):
    """The release doesn't run, with the reason."""


def statement(bundle):
    """What was signed, read from the bundle after its signature has been checked."""
    return json.loads(base64.b64decode(json.loads(bundle.read_text())["dsseEnvelope"]["payload"]))


def checked(version):
    """Fetches a release and holds it against the rules. Returns its folder's content and who approved it."""
    base = f"{CODE}api/packages/shop/generic/{RULES['repository'].split('/')[1]}/{version}/"
    folder = Path(tempfile.mkdtemp(dir="/tmp"))
    for file in ("release.tar.gz", "provenance.sig.json"):
        try:
            (folder / file).write_bytes(me.send(base + file))
        except Refused as error:
            raise No("there is no such release" if file == "release.tar.gz" else "nobody signed it") if error.code == 404 else error from None
    got = subprocess.run(["cosign", "verify-blob-attestation", "--key", "/lab/release.pub", "--insecure-ignore-tlog", "--type", "slsaprovenance1", "--bundle", str(folder / "provenance.sig.json"), str(folder / "release.tar.gz")],
                         capture_output=True, text=True, timeout=30, env={"HOME": "/tmp", "PATH": "/usr/local/bin:/usr/bin:/bin"})
    if got.returncode:
        raise No("its signature doesn't match")
    made = statement(folder / "provenance.sig.json")["predicate"]
    source = made["buildDefinition"]["externalParameters"]
    if made["runDetails"]["builder"]["id"] != RULES["builder"]:
        raise No(f"another builder made it: {made['runDetails']['builder']['id']}")
    if source["repository"] != RULES["repository"] or source["ref"] != RULES["ref"]:
        raise No(f"it came from {source['repository']} {source['ref']}")
    commit = made["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"]
    return folder, commit, approval(version, commit)


def approval(version, commit):
    """Somebody has to approve the release who wrote none of the change. A person approves with a comment, which only that person can write."""
    try:
        pull = me.ask(f"{API}repos/{RULES['repository']}/commits/{commit}/pull")
    except Refused as error:
        raise No("the change behind it went in without a review") if error.code == 404 else error from None
    wrote = {pull["user"]["login"]} | {c["author"]["login"] for c in me.ask(f"{API}repos/{RULES['repository']}/pulls/{pull['number']}/commits") if c.get("author")}
    said = [c["user"]["login"] for i in me.ask(f"{API}repos/shop/releases/issues?state=all&limit=50") if i["title"] == title(RULES["repository"].split("/")[1], version)
            for c in me.ask(f"{API}repos/shop/releases/issues/{i['number']}/comments") if c["body"].strip() == f"approve {commit}" and c["created_at"] == c["updated_at"]]
    others = [name for name in said if name not in wrote]
    if not others:
        raise No(f"{said[0]} wrote the change, so that approval doesn't count" if said else "nobody has approved it")
    return others[0]


def run(version, who):
    folder, commit, approver = checked(version)
    with tarfile.open(folder / "release.tar.gz") as tar:
        tar.extractall(folder / "content", filter="data")
    out = subprocess.run([sys.executable, "-I", "-S", "-c", f"import sys; sys.path.insert(0, {str(folder / 'content')!r}); import price_list; print(price_list.show())"], capture_output=True, text=True, timeout=10)
    if out.returncode:
        raise No("it doesn't start: " + plain(out.stderr)[-120:])
    now = {"release": version, "commit": commit, "approved_by": approver, "started_by": who, "says": out.stdout.strip()}
    (STATE / "now.json").write_text(json.dumps(now))
    return now


class Till(BaseHTTPRequestHandler):
    def reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(json.loads((STATE / "now.json").read_text()) if (STATE / "now.json").exists() else {"release": None})

    def do_POST(self):
        who = person(self.connection.getpeercert())
        version = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 60)).decode(errors="replace").strip()
        entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "who": who, "release": version[:40]}
        try:
            if not version.replace(".", "").replace("-", "").isalnum():
                raise No("that isn't a version")
            entry.update(run(version, who), answer="running")
        except No as reason:
            entry.update(answer="refused", why=str(reason))
        except (Refused, OSError, KeyError, ValueError, subprocess.TimeoutExpired) as error:
            entry.update(answer="failed", why=f"{type(error).__name__} {plain(error)[:160]}")  # anything unexpected means no
        with lock, LOG.open("a") as log:
            log.write(json.dumps(entry) + "\n")
        self.reply(entry)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    lock = threading.Lock()
    me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
    next(renew := fresh())
    threading.Thread(target=lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], daemon=True).start()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/till.pem", "/keys/till-key.pem")
    context.load_verify_locations("/lab/ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    server = ThreadingHTTPServer(("", 8443), Till)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print("the till is ready", flush=True)
    server.serve_forever()
