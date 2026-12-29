"""
What the platform gives the shop, and what stands between it and the network. The shop's own code comes from a signed release in /release.

8443   for the edge alone: another caller is refused before the shop sees a request
8444   for the administrator, from the administration zone: which release runs, and how many sessions are open
"""

import collections
import hashlib
import importlib
import json
import os
import re
import ssl
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pg8000.exceptions
import pg8000.native
from common import KEYS, Caller, Refused, fresh, person

AREA, NOW = KEYS + "shopfront/", Path("/release/now.json")
PICTURES, EVENTS = "https://pictures.osa.test:8443/", "https://site-events.osa.test:8443/"
GONE = {"28P01", "57P01", "08006", "28000"}   # the account ended, or somebody ended the connection


class House:
    address, breached = "https://store.osa.test:8443", set(Path("/leaked.txt").read_text().split())

    def __init__(self):
        self.lock, self.link, self.until, self.secret, self.read = threading.Lock(), None, 0, b"", 0
        self.told, self.token_, self.token_until = collections.deque(maxlen=10_000), "", 0

    def keys(self, path):
        if time.time() > self.token_until:
            self.token_, self.token_until = json.loads(me.send(AREA + "auth/cert/login", "POST", b'{"name": "shopfront"}'))["auth"]["client_token"], time.time() + 60
        return json.loads(me.send(AREA + path, headers={"X-Vault-Token": self.token_}))

    def connect(self):
        got = self.keys("database/creds/shopfront")
        self.link = pg8000.native.Connection(got["data"]["username"], host="store-db.osa.test", database="shop", password=got["data"]["password"], timeout=5,
                                             ssl_context=ssl.create_default_context(cafile="/lab/ca.pem"))
        self.until = time.time() + got["lease_duration"] / 2

    def run(self, sql, **values):
        with self.lock:
            if time.time() > self.until:
                self.connect()
            try:
                return self.link.run(sql, **values) or []
            except pg8000.exceptions.DatabaseError as error:
                if not isinstance(error.args[0], dict) or error.args[0].get("C") not in GONE:
                    raise
            except (pg8000.exceptions.InterfaceError, OSError):
                pass
            self.connect()
            return self.link.run(sql, **values) or []

    def session_key(self):
        """Read again every five seconds, so a new secret ends the old sessions at once."""
        if time.time() - self.read > 5:
            self.secret, self.read = self.keys("secret/data/session")["data"]["data"]["value"].encode(), time.time()
        return self.secret

    def event(self, what, **about):
        self.told.append({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "what": what, **about})

    def send_events(self):
        while True:
            while self.told:
                try:
                    me.ask(EVENTS, "POST", self.told[0])
                    self.told.popleft()
                except (Refused, OSError) as error:   # they wait here until the store answers
                    print("events:", type(error).__name__, flush=True)
                    break
            time.sleep(0.5)

    def keep(self, name, data):
        me.put(PICTURES + name, data)

    def fetch(self, name):
        return me.send(PICTURES + name)


class Door(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = "shop", "", "HTTP/1.1"

    def give(self, code, headers, body):
        self.send_response(code)
        for name, value in {**headers, "Content-Length": str(len(body)), "Connection": "close"}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def answer(self):
        who = person(self.connection.getpeercert())
        if who != "edge":
            house.event("not the edge", customer=who, client=self.client_address[0])
            return self.give(403, {"Content-Type": "text/plain"}, b"This machine answers the edge alone.\n")
        size, where = int(self.headers.get("Content-Length") or 0), urllib.parse.urlsplit(self.path)
        headers = {k.lower(): v for k, v in self.headers.items()}
        limit = code.LARGEST_PICTURE if where.path == "/pictures" else code.LARGEST_FORM
        if not 0 <= size <= limit or "transfer-encoding" in headers:
            return self.give(413, {"Content-Type": "text/plain"}, b"That is too large.\n")
        asked = code.Request(self.command, where.path, {k: v[0] for k, v in urllib.parse.parse_qs(where.query, max_num_fields=20).items()}, headers, self.rfile.read(size), headers.get("x-real-ip", ""))
        try:
            got = shop.answer(asked)
        except Exception as error:   # the visitor gets a number, and the details stay in the log
            number = os.urandom(4).hex()
            print(number, traceback.format_exc(limit=-3), flush=True)
            house.event("error", number=number, kind=type(error).__name__, client=asked.client)
            got = code.page("Something went wrong", f"<p>Tell us this number: {number}</p>", 500)
        self.give(got.code, got.headers, got.body)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = answer

    def log_message(self, *args):
        pass


def readers():
    """The programs that a lab on top of this one lets ask for the price of an order."""
    file = Path("/keys/readers")
    return file.read_text().split() if file.exists() else []


class Desk(Door):
    def answer(self):
        shown = self.connection.getpeercert()
        who = person(shown)
        # A program has a workload identity, and a person a certificate of the lab's own authority. Neither passes for the other
        program = next((name.removeprefix("spiffe://osa.test/") for kind, name in shown.get("subjectAltName", ()) if kind == "URI"), None)
        if program in readers() and self.command == "GET" and re.fullmatch(r"/orders/\d{1,9}", self.path):   # a payment service asks here what an order costs
            row = house.run("SELECT total FROM purchase WHERE id = :id", id=int(self.path[8:]))
            return self.give(200 if row else 404, {"Content-Type": "application/json"}, json.dumps({"order": self.path[8:], "pence": row[0][0]} if row else {"why": "no such order"}).encode())
        house.event("administration", customer=who, client=self.client_address[0], asked=self.path[:60])
        if program or who != "mei" or self.command != "GET":
            return self.give(403, {"Content-Type": "application/json"}, b'{"refused": "this page is for the administrator"}')
        body = {**json.loads(NOW.read_text()), "started": STARTED, "customers": house.run("SELECT count(*) FROM customer")[0][0], "sessions": house.run("SELECT count(*) FROM session")[0][0]}
        self.give(200, {"Content-Type": "application/json"}, json.dumps(body).encode())

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = answer


class Server(ThreadingHTTPServer):
    def process_request_thread(self, request, address):
        try:
            request.settimeout(10)
            request = context.wrap_socket(request, server_side=True)
            request.read(0)
        except (ssl.SSLError, OSError):
            house.event("no certificate", client=address[0])
            return self.shutdown_request(request)
        super().process_request_thread(request, address)

    def handle_error(self, request, address):
        pass


def watch(release):
    """A new release starts in a new process, with nothing left of the last one."""
    while json.loads(NOW.read_text())["release"] == release["release"] and json.loads(NOW.read_text())["at"] == release["at"]:
        time.sleep(0.5)
    print("another release is there", flush=True)
    os._exit(0)


if __name__ == "__main__":
    me, STARTED = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key"), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    next(renew := fresh())
    house = House()
    if sys.argv[1:2] == ["try"]:   # what the shop's own account may do in the database, for the tests
        try:
            sys.exit(print("done:", house.run(sys.argv[2])))
        except pg8000.exceptions.DatabaseError as error:
            sys.exit(print("refused:", error.args[0]["M"]))
    if sys.argv[1:2] == ["hold"]:   # an account that somebody copied: it works, and after `site rotate` it has to be useless
        got = house.keys("database/creds/shopfront")["data"]
        for wait in (0, 60):
            until = time.time() + wait
            while time.time() < until and not Path("/tmp/again").exists():
                time.sleep(0.2)
            try:
                pg8000.native.Connection(got["username"], host="store-db.osa.test", database="shop", password=got["password"], timeout=5, ssl_context=ssl.create_default_context(cafile="/lab/ca.pem"))
                print("the copied account signs in", flush=True)
            except pg8000.exceptions.DatabaseError as error:
                print("refused:", error.args[0]["C"], flush=True)
        sys.exit()
    while not NOW.exists():
        print("no release yet", flush=True)
        time.sleep(1)
    release = json.loads(NOW.read_text())
    folder = Path("/release/versions") / release["folder"]
    if hashlib.sha256((folder / "shopfront.py").read_bytes()).hexdigest() != release["shopfront.py"]:
        sys.exit("the code isn't what the deployer checked")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(folder))
    code = importlib.import_module("shopfront")
    shop = code.Shop(house)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/shopfront.pem", "/keys/shopfront-key.pem")
    context.load_verify_locations("/lab/trust.pem")
    context.verify_mode, context.minimum_version = ssl.CERT_REQUIRED, ssl.TLSVersion.TLSv1_3
    for job in (lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], house.send_events, lambda: watch(release), Server(("", 8444), Desk).serve_forever):
        threading.Thread(target=job, daemon=True).start()
    print(f"the shop is ready: release {release['release']}", flush=True)
    Server(("", 8443), Door).serve_forever()
