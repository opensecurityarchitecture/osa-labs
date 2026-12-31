"""
A small cloud account: some settings, the shop's services, and a policy that decides which release may run. A job signs in with its statement from the
token service, and gets the role that the statement fits, for a few minutes. A person can change a setting by hand, as in any cloud. The next
comparison with the code finds it.
"""

import base64
import json
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import till
from common import Caller, Refused, fresh, person, plain

STATE, LOG = Path("/state/production.json"), Path("/evidence/production.jsonl")
MAY = json.loads(Path("/roles.json").read_text())  # which job may take which role, by the claims of its statement
FIRST = {"settings": json.loads(Path("/first.json").read_text()), "release": None, "blocked": {}}   # production begins as the code says
LIKE = {**FIRST["settings"], "turned away": ["203.0.113.66"]}   # every setting there is, with an example


class No(Exception):
    """Production says no, with the reason."""


def unpacked(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def genuine(statement):
    """Checks the signature with the key that the token service publishes now, and then who it is from, who it is for and how old it is."""
    try:
        head, claims, signature = statement.split(".")
        raw, said = unpacked(signature), json.loads(unpacked(claims))
        kind = json.loads(unpacked(head))
        if kind["alg"] != "ES384" or len(raw) != 96:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise No("that isn't a statement") from None
    with urllib.request.urlopen("https://tokens.osa.test:8443/", context=ssl.create_default_context(cafile="/lab/ca.pem"), timeout=10) as answer:  # public, so no certificate is shown
        key = json.loads(answer.read())
    if kind.get("kid") != key["kid"]:
        raise No("it was signed with a key that has been withdrawn")

    def number(value):  # openssl wants the two halves of the signature as numbers in DER
        value = value.lstrip(b"\0") or b"\0"
        value = b"\0" + value if value[0] & 0x80 else value
        return b"\x02" + bytes([len(value)]) + value
    halves = number(raw[:48]) + number(raw[48:])
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "signature").write_bytes(b"\x30" + bytes([len(halves)]) + halves)
        Path(folder, "key.pem").write_text(key["pem"])
        got = subprocess.run(["openssl", "dgst", "-sha384", "-verify", f"{folder}/key.pem", "-signature", f"{folder}/signature"], input=f"{head}.{claims}".encode(), capture_output=True, timeout=10)
    if got.returncode:
        raise No("its signature doesn't match")
    if said["iss"] != "https://tokens.osa.test:8443" or said["aud"] != "production":
        raise No("it is from somebody else, or for somebody else")
    if not said["nbf"] <= time.time() < said["exp"]:
        raise No("it has run out")
    return said


def sign_in(body):
    said = genuine(body["statement"])
    role = body["role"]
    if role not in MAY or any(said.get(claim) != value for claim, value in MAY[role]["claims"].items()):
        raise No(f"{said['sub']} may not take the role {role}")
    session = secrets.token_urlsafe(32)
    sessions[session] = {"role": role, "until": time.time() + MAY[role]["minutes"] * 60, "job": said["sub"], "run": said["run"], "commit": said["commit"]}
    return {"session": session, "until": sessions[session]["until"]}, {"job": said["sub"], "run": said["run"], "role": role}


def who_calls(handler):
    """A job shows its session. A person shows a certificate, and has the console's rights: to look, and to change a setting by hand."""
    token = (handler.headers.get("Authorization") or "").removeprefix("Bearer ")
    if token:
        found = sessions.get(token)
        if not found or time.time() >= found["until"]:
            raise No("this session has run out, or never was")
        return found["role"], found["job"]
    certificate = handler.connection.getpeercert()
    return "console", person(certificate) if certificate else "nobody"


def change(role, who, path, body):
    if path == "/settings" and role in ("deploy", "console") and (role == "deploy" or who == "mei"):
        for name, value in body["settings"].items():   # say no at once. A comparison would find it minutes later
            if name not in LIKE:
                raise No(f"there is no setting {name}. There are: {', '.join(LIKE)}")
            if type(value) is not type(LIKE[name]):
                raise No(f"{name} looks like {json.dumps(LIKE[name])}")
        why = f": {str(body['why'])[:200]}" if body.get("why") else ""
        state["settings"] = body["settings"] if role == "deploy" else {**state["settings"], **body["settings"]}
        state["by_hand"] = {} if role == "deploy" else {**state.get("by_hand", {}), **{name: f"{who} at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}{why}" for name in body["settings"]}}
        return {"settings": state["settings"]}
    if path == "/release" and role == "deploy":
        version = str(body["version"])
        if why := state["blocked"].get(version):
            raise No(f"release {version} is blocked: {why}")
        state["release"] = till.run(version, who)
        return state["release"]
    if path == "/blocked" and role == "console" and who == "omar":
        state["blocked"] = body["blocked"]
        return {"blocked": state["blocked"]}
    if path == "/revoke" and role == "console" and who == "omar":
        ended = len(sessions)
        sessions.clear()
        return {"sessions_ended": ended}
    raise No(f"{who} may not do that in the role {role}")


class Production(BaseHTTPRequestHandler):
    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        try:
            role, who = who_calls(self)
            if who == "nobody":
                raise No("show a certificate or a session")
            self.reply(200, {**state, "you": who, "role": role})
        except No as reason:
            self.reply(403, {"why": str(reason)})

    def do_POST(self):
        entry, code, said = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "asked": self.path}, 200, {}
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 16384)))
            with lock:
                if self.path == "/session":
                    said, more = sign_in(body)
                    entry.update(more, answer="given")
                else:
                    role, who = who_calls(self)
                    entry.update(who=who, role=role)
                    said = change(role, who, self.path, body)
                    STATE.write_text(json.dumps(state, indent=1))
                    entry.update(answer="done", what=body)
        except (No, till.No) as reason:
            code, said = 403, {"why": str(reason)}
            entry.update(answer="refused", why=str(reason))
        except (Refused, OSError, KeyError, ValueError, TypeError, subprocess.TimeoutExpired) as error:
            code, said = 400, {"why": "that isn't a request production knows"}
            entry.update(answer="failed", why=f"{type(error).__name__} {plain(error)[:160]}")
        with written, LOG.open("a") as log:
            log.write(json.dumps(entry) + "\n")
        self.reply(code, said)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    lock, written, sessions = threading.Lock(), threading.Lock(), {}
    state = json.loads(STATE.read_text()) if STATE.exists() else FIRST
    till.me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
    next(renew := fresh())
    threading.Thread(target=lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], daemon=True).start()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/production.pem", "/keys/production-key.pem")
    context.load_verify_locations("/lab/ca.pem")
    context.verify_mode = ssl.CERT_OPTIONAL  # a job has no certificate, and shows its session
    server = ThreadingHTTPServer(("", 8443), Production)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print("production is ready", flush=True)
    server.serve_forever()
