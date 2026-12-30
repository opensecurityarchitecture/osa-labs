"""
Two small services with made-up data. Neither has a password or a key in its settings.

records   answers calls, and reads its database with an account that lasts minutes
orders    a job that asks for the records every few seconds. It has no password at all
"""

import json
import os
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ID, BUNDLE, SETUP_CA = "/run/id/svid.0", "/run/id/bundle.0.pem", "/lab/ca.pem"
EVERY, LATE = 10, 100   # seconds. An identity lasts 300, and the issuer's agent has a new one at about half of that. With 100 left, the renewals have failed
told = set()   # the certificates that an alert has named already


def identity():
    """Asks the agent on this machine who we are. It looks at the container that asks, so nothing is shown and nothing is typed."""
    got = subprocess.run(["spire-agent", "api", "fetch", "x509", "-socketPath", "/run/spire/agent.sock", "-write", "/run/id/", "-silent"], capture_output=True, text=True)
    if got.returncode:
        raise PermissionError((got.stdout + got.stderr).strip()[-120:])


def fresh(context=None):
    """Asks for the identity again every ten seconds, so that a new one is in use soon after the issuer has it. It lasts five minutes."""
    while True:
        try:
            identity()
            if context:
                context.load_cert_chain(ID + ".pem", ID + ".key")
                context.load_verify_locations(BUNDLE)
        except (PermissionError, OSError) as error:
            print("identity:", error, flush=True)
            if not os.path.exists(ID + ".pem"):
                time.sleep(2)
                continue
        yield


def ask(url, method="GET", body=None, token=None, trust=BUNDLE):
    """Calls another service. Both sides show a certificate."""
    context = ssl.create_default_context(cafile=trust)
    context.load_cert_chain(ID + ".pem", ID + ".key")
    request = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"X-Vault-Namespace": "workloads", **({"X-Vault-Token": token} if token else {})})
    with urllib.request.urlopen(request, context=context, timeout=6) as answer:
        return json.loads(answer.read() or "{}")


class Database:
    """Keeps one account in memory, and changes it at half its life or when the database refuses it."""

    def __init__(self):
        self.lock, self.link, self.until = threading.Lock(), None, 0

    def connect(self):
        import pg8000.native
        token = ask("https://keys.osa.test:8200/v1/auth/cert/login", "POST", {"name": "records"}, trust=SETUP_CA)["auth"]["client_token"]
        got = ask("https://keys.osa.test:8200/v1/database/creds/records", token=token, trust=SETUP_CA)
        self.link = pg8000.native.Connection(got["data"]["username"], host="db.osa.test", database="shop", password=got["data"]["password"], timeout=5,
                                             ssl_context=ssl.create_default_context(cafile=SETUP_CA))
        self.until = time.time() + got["lease_duration"] / 2

    def run(self, question):
        with self.lock:
            if time.time() > self.until:
                self.connect()
            try:
                return self.link.run(question)
            except Exception:
                self.connect()
                return self.link.run(question)


def note(file="calls", **what):
    with open(f"/evidence/{file}.jsonl", "a") as log:
        log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "service": "records", **what}) + "\n")


def ends_soon(caller, certificate):
    """Whoever is called sees how long the caller's certificate still lasts. So a renewal that fails is known before the service stops."""
    left = int(ssl.cert_time_to_seconds(certificate["notAfter"]) - time.time())
    if left < LATE and certificate["serialNumber"] not in told:
        told.add(certificate["serialNumber"])
        owner = json.load(open("/rules/owners.json")).get(caller, "nobody") if os.path.exists("/rules/owners.json") else "nobody"
        note("alerts", alert="a certificate isn't renewed", caller=caller, owner=owner, seconds_left=left, case="omar")
    return left


class Records(BaseHTTPRequestHandler):
    def answer(self):
        certificate = self.connection.getpeercert()
        caller = next((v for k, v in certificate.get("subjectAltName", ()) if k == "URI"), "nobody")
        what, allowed = f"{self.command} {self.path}", json.load(open("/rules/access.json"))
        code, body = 403, {"refused": what}
        if what in allowed.get(caller, []):
            try:
                code, body = 200, {"records": database.run("select count(*) from customer")[0][0]}
            except Exception as error:
                code, body = 502, {"records": type(error).__name__}
        note(caller=caller, source=self.client_address[0], call=what, result=code, seconds_left=ends_soon(caller, certificate) if caller in allowed else None)
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_DELETE = do_POST = answer

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    def process_request_thread(self, request, address):
        try:
            request.settimeout(6)
            request = context.wrap_socket(request, server_side=True)
            request.read(0)
        except (ssl.SSLError, OSError) as error:
            note(caller="nobody", source=address[0], call="connect", result=getattr(error, "verify_message", "") or getattr(error, "reason", "") or type(error).__name__)
            return self.shutdown_request(request)
        super().process_request_thread(request, address)


if __name__ == "__main__":
    if sys.argv[1:2] == ["call"]:  # one call, for the tests: call GET /records
        try:
            if "--as-is" not in sys.argv:
                identity()
            print(200, ask("https://records.osa.test:8443" + sys.argv[3], sys.argv[2]))
        except urllib.error.HTTPError as error:
            print(error.code, error.read().decode())
        except Exception as error:
            print("refused:", type(error).__name__, str(error)[:160])
    elif os.environ["ROLE"] == "records":
        context, database = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), Database()
        context.verify_mode, context.minimum_version = ssl.CERT_REQUIRED, ssl.TLSVersion.TLSv1_3
        renew = fresh(context)
        next(renew)
        threading.Thread(target=lambda: [time.sleep(EVERY) or next(renew) for _ in iter(int, 1)], daemon=True).start()
        Server(("", 8443), Records).serve_forever()
    else:
        renew, last = fresh(), 0
        while True:
            if time.time() - last > EVERY:
                next(renew)
                last = time.time()
            try:
                print(ask("https://records.osa.test:8443/records"), flush=True)
            except Exception as error:
                print("no records:", error, flush=True)
            time.sleep(5)
