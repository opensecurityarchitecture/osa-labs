"""
Swaps the token that a job has for one that names the job: its repository, branch, workflow and event. The code server says what those are, so a job
can't choose them. The statement is signed in the key service and lasts five minutes. Production decides what such a job may do.

Security operations can close the service. When they open it again it signs with a new key and publishes that one alone, so no older statement counts.
"""

import base64
import json
import re
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from common import API, CODE, KEYS, Caller, Refused, fresh, person, plain

ISSUER, AUDIENCES, LOG, CLOSED = "https://tokens.lab.test:8443", ("production",), Path("/evidence/tokens.jsonl"), Path("/state/closed")


class No(Exception):
    """The job gets no statement, with the reason."""


def plainly(data):
    return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")


def the_run(token, repository):
    """A token that the code server still accepts belongs to a job that is running now. It names the run, and the server knows the rest."""
    try:
        claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==="))
        run, job = next(s for s in claims["scp"].split() if s.startswith("Actions.Results:")).split(":")[1:3]
    except (IndexError, KeyError, ValueError, StopIteration):
        raise No("that isn't a job's token") from None
    try:
        me.send(f"{CODE}twirp/github.actions.results.api.v1.ArtifactService/ListArtifacts", "POST", json.dumps({"workflow_run_backend_id": run, "workflow_job_run_backend_id": job}).encode(),
                {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    except Refused:
        raise No("the code server doesn't know this token, or the job is over") from None
    try:
        return me.ask(f"{API}repos/{repository}/actions/runs/{int(run)}")
    except Refused:
        raise No(f"that run doesn't belong to {repository}") from None


def keys(path, body=None):
    """A call to the key service, with a sign-in of its own."""
    token = me.ask(f"{KEYS}workloads/auth/cert/login", "POST", {"name": "tokens"})["auth"]["client_token"]
    got = me.send(f"{KEYS}workloads/transit/{path}", "POST" if body is not None else "GET", json.dumps(body).encode() if body is not None else None, {"X-Vault-Token": token, "Content-Type": "application/json"})
    return json.loads(got or b"{}").get("data")


def published():
    """The one key that counts now. Whoever checks a statement asks for it here."""
    got = keys("keys/job-statements")
    return {"kid": str(got["latest_version"]), "alg": "ES384", "pem": got["keys"][str(got["latest_version"])]["public_key"]}


def statement(body):
    if CLOSED.exists():
        raise No("security operations closed this service")
    repository, audience = str(body["repository"]), body["audience"]
    if not re.fullmatch(r"[a-z0-9-]+/[a-z0-9-]+", repository) or audience not in AUDIENCES:
        raise No("name one of our repositories, and who the statement is for")
    run = the_run(body["token"], repository)
    if not run.get("head_branch"):
        raise No("a job for a proposed change gets no statement")
    workflow, now = run["path"].split("@")[0].split("/")[-1], int(time.time())
    claims = {"iss": ISSUER, "aud": audience, "iat": now, "nbf": now - 5, "exp": now + 300, "jti": uuid.uuid4().hex, "repository": repository, "ref": f"refs/heads/{run['head_branch']}",
              "event": run["event"], "workflow": workflow, "commit": run["head_sha"], "run": str(run["id"]), "sub": f"repo:{repository}:ref:refs/heads/{run['head_branch']}:workflow:{workflow}:event:{run['event']}"}
    version = published()["kid"]
    text = plainly({"alg": "ES384", "typ": "JWT", "kid": version}) + "." + plainly(claims)
    got = keys("sign/job-statements/sha2-384", {"input": base64.b64encode(text.encode()).decode(), "marshaling_algorithm": "jws", "key_version": int(version)})
    return claims, f"{text}.{got['signature'].split(':')[-1]}"


def switch(who, what):
    if who != "omar":
        raise No(f"{who} may not close or open this service")
    if what == "/stop":
        CLOSED.touch()
    else:
        keys("keys/job-statements/rotate", {})
        CLOSED.unlink(missing_ok=True)
    return {"closed": CLOSED.exists(), "key": published()["kid"]}


class Tokens(BaseHTTPRequestHandler):
    def reply(self, code, said):
        data = json.dumps(said).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        try:
            self.reply(200, published())
        except (Refused, OSError):
            self.reply(503, {"why": "the key service gives no answer"})

    def do_POST(self):
        entry, code, said = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, 200, {}
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 8192)))
            if self.path in ("/stop", "/start"):
                certificate = self.connection.getpeercert()
                who = person(certificate) if certificate else "nobody"
                entry.update(who=who, asked=self.path)
                said = switch(who, self.path)
                entry.update(said, answer="done")
            else:
                claims, said["statement"] = statement(body)
                entry.update(subject=claims["sub"], run=claims["run"], audience=claims["aud"], answer="given")
        except No as reason:
            code, said = 403, {"why": str(reason)}
            entry.update(answer="refused", why=str(reason))
        except (Refused, OSError, KeyError, ValueError, TypeError) as error:
            code, said = 400, {"why": "that isn't a request this service knows"}
            entry.update(answer="failed", why=f"{type(error).__name__} {plain(error)[:160]}")
        with lock, LOG.open("a") as log:
            log.write(json.dumps(entry) + "\n")
        self.reply(code, said)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    lock = threading.Lock()
    me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
    next(renew := fresh())
    threading.Thread(target=lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], daemon=True).start()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/tokens.pem", "/keys/tokens-key.pem")
    context.load_verify_locations("/lab/ca.pem")
    context.verify_mode = ssl.CERT_OPTIONAL  # a job has no certificate. Security operations show theirs
    server = ThreadingHTTPServer(("", 8443), Tokens)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print("the token service is ready", flush=True)
    server.serve_forever()
