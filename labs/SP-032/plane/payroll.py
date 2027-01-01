"""
Two programs on one old machine. The payroll application believes whatever name stands in the header Remote-User, as many old applications do, so it answers this
machine alone. The connector in front takes calls from the gateway's certificate, checks the gateway's signature on the name, and only then writes that header.
"""

import base64
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from common import No, keep_fresh, note, serve
from keycloak import unpacked
from tokens import fits

LOG, used = "/evidence/payroll-old.jsonl", {}


class Old(BaseHTTPRequestHandler):
    """The application from before anybody thought of signing in. It can't be changed."""

    def do_GET(self):
        said = json.dumps({"app": "payroll", "you": self.headers.get("Remote-User", "nobody"), "payslip": "December 2026"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(said)))
        self.end_headers()
        self.wfile.write(said)

    def log_message(self, *_):
        pass


def key(path="/lab/pass-on.pub"):
    raw = base64.b64decode("".join(x for x in Path(path).read_text().splitlines() if "-" not in x[:1]))[-96:]
    return [base64.urlsafe_b64encode(half).decode().rstrip("=") for half in (raw[:48], raw[48:])]


def named(call):
    """The person that the gateway vouches for, for this one call."""
    try:
        head, claims, signature = call.headers["X-Signed-In"].split(".")
        said, raw = json.loads(unpacked(claims)), unpacked(signature)
        good = json.loads(unpacked(head))["alg"] == "ES384" and len(raw) == 96 and fits(f"{head}.{claims}", raw, *key())
    except (AttributeError, KeyError, TypeError, ValueError):
        raise No(403, "nobody vouches for this call") from None
    if not good or said["aud"] != "payroll-old" or said["for"] != f"{call.method} {call.path}" or not said["iat"] - 10 <= time.time() < said["exp"] or said["jti"] in used:
        raise No(403, "the gateway didn't sign this, or not for this call")
    used[said["jti"]] = time.time()
    return said["sub"]


def answer(call):
    try:
        if call.program != "legacy-gateway":
            raise No(403, "this machine takes calls from the gateway alone")
        who = named(call)
        if call.method != "GET":
            raise No(405, "the old application only shows things")
    except No as no:
        note(LOG, by=call.program or call.person or "nobody", source=call.address, answer=no.code, why=no.why)
        raise
    request = urllib.request.Request(f"http://127.0.0.1:8080{call.path}", headers={"Remote-User": who})
    with urllib.request.urlopen(request, timeout=10) as got:
        note(LOG, by=call.program, who=who, source=call.address, answer=200)
        return json.loads(got.read())


if __name__ == "__main__":
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 8080), Old).serve_forever, daemon=True).start()
    keep_fresh()
    print("payroll-old is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None)
