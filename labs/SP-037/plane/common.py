"""What the programs of this lab share: an identity from the identity service, calls over mutual TLS, and a server that knows who is calling."""

import http.client
import json
import os
import re
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ACCESS, RECORDINGS, KEYS = "https://access.osa.test:8443/", "https://recordings.osa.test:8443/", "https://keys.osa.test:8200/v1/"


class Refused(Exception):
    def __init__(self, code, text):
        super().__init__(f"{code} {text}")
        self.code, self.text = code, text


def identity(folder):
    """Asks the agent on this machine for this program's certificate, which lasts five minutes."""
    got = subprocess.run(["spire-agent", "api", "fetch", "x509", "-socketPath", "/run/spire/agent.sock", "-write", folder, "-silent"], capture_output=True, text=True)
    if got.returncode:
        raise OSError("no identity: " + (got.stdout + got.stderr).strip()[-160:])
    return f"{folder}/svid.0.pem", f"{folder}/svid.0.key"


def still_connected():
    """A program beside another shares its network. When that one starts again, this one is left with a network that leads nowhere, so it stops, and starts again in the new one."""
    while True:
        time.sleep(3)
        if set(os.listdir("/sys/class/net")) <= {"lo"}:
            print("the network of this machine is gone", flush=True)
            os._exit(1)


def keep_fresh(folder="/run/id"):
    """Waits for the first identity, and then renews it each minute."""
    threading.Thread(target=still_connected, daemon=True).start()
    while True:
        try:
            pair = identity(folder)
            break
        except OSError as error:
            print(error, flush=True)
            time.sleep(2)

    def renew():
        while True:
            time.sleep(60)
            try:
                identity(folder)
            except OSError as error:
                print(error, flush=True)
    threading.Thread(target=renew, daemon=True).start()
    return pair


def trust(pair):
    context = ssl.create_default_context(cafile="/lab/ca.pem")
    context.load_verify_locations("/lab/identity-root.pem")
    context.load_cert_chain(*pair)
    return context


def ask(pair, url, body=None, headers=None, method=None):
    request = urllib.request.Request(url, method=method or ("POST" if body is not None else "GET"), data=json.dumps(body).encode() if body is not None else None, headers=headers or {})
    try:
        with urllib.request.urlopen(request, context=trust(pair), timeout=10) as answer:
            return json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as error:
        text = error.read().decode(errors="replace")
        try:
            text = json.loads(text)["why"]
        except (ValueError, KeyError, TypeError):
            pass
        raise Refused(error.code, text[:400]) from None


class Line:
    """One open connection to the recording store. Each piece is answered before the next one goes."""

    def __init__(self, pair, name):
        self.wire, self.name = http.client.HTTPSConnection("recordings.osa.test", 8443, context=trust(pair), timeout=3), name

    def send(self, what):
        self.wire.request("POST", f"/append/{self.name}", json.dumps(what).encode())
        answer = self.wire.getresponse()
        said = answer.read()
        if answer.status != 200:
            raise Refused(answer.status, said.decode(errors="replace")[:200])


def who(certificate):
    """The person or the program in the certificate that a caller showed. People's come from the lab's authority, and programs' from the identity service."""
    for kind, value in certificate.get("subjectAltName", ()):
        if kind == "URI" and value.startswith("spiffe://osa.test/"):
            return "program", value.removeprefix("spiffe://osa.test/")
    name = next((v for part in certificate.get("subject", ()) for k, v in part if k == "commonName"), "nobody")
    return "person", name


def serve(pair, answer):
    """`answer(kind, name, address, method, path, body)` returns what goes back, or raises Refused."""
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 60

        def handle_one(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                said, code = answer(*who(self.connection.getpeercert()), self.client_address[0], self.command, self.path, json.loads(body) if body else {}), 200
            except Refused as error:
                said, code = {"why": error.text}, error.code
            except (KeyError, ValueError, TypeError, OSError) as error:
                print("error:", type(error).__name__, error, flush=True)
                said, code = {"why": "that isn't a request this service knows"}, 400
            data = json.dumps(said).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_GET = do_POST = handle_one

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def get_request(self):  # the certificate changes every few minutes, so read it for each connection
            wire, address = self.socket.accept()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*pair)
            context.load_verify_locations("/lab/ca.pem")
            context.load_verify_locations("/lab/identity-root.pem")
            context.verify_mode = ssl.CERT_REQUIRED
            wire.settimeout(10)
            return context.wrap_socket(wire, server_side=True, do_handshake_on_connect=False), address

        def handle_error(self, request, client_address):
            pass
    Server(("", 8443), Handler).serve_forever()


def stamp(when=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))


def note(file, **what):
    with open(file, "a") as log:
        log.write(json.dumps({"time": stamp(), **what}) + "\n")


def new_key(folder):
    """A key for one session, on P-384. It never leaves this folder, and the folder goes when the session ends."""
    subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", "", "-f", f"{folder}/key"], check=True)
    return Path(folder, "key.pub").read_text().strip()


__all__ = ["ACCESS", "KEYS", "RECORDINGS", "Line", "Path", "Refused", "ask", "identity", "json", "keep_fresh", "new_key", "note", "os", "re", "serve", "stamp", "subprocess", "tempfile", "threading", "time"]
