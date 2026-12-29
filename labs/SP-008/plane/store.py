"""
Two small stores that the shop alone may write to, by its own certificate.

pictures   keeps an upload under the name the shop gives it, once. Nothing here can start a file: it goes out as bytes, or not at all
events     keeps each event as a line of JSON, and raises an alert by a few rules. Whoever writes here can't read it back
"""

import collections
import json
import os
import re
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from common import person

KIND, SHOP = os.environ["KIND"], "spiffe://osa.test/shopfront"
PICTURES, LOG = Path("/pictures"), Path("/evidence")
# title, what has to happen, how often, in how many seconds, counted by
ALERTS = [("Many failed sign-ins for one customer", "sign-in failed", 5, 300, "customer"), ("Many failed sign-ins from one address", "sign-in failed", 10, 300, "client"),
          ("A customer asks for what isn't theirs", "access denied", 3, 300, "customer"), ("A file that the shop refuses", "upload refused", 1, 60, "customer"),
          ("Somebody went round the edge", "not the edge", 1, 60, "client"), ("Somebody went round the edge", "no certificate", 1, 60, "client")]
seen, lock = collections.defaultdict(collections.deque), threading.Lock()


def write(name, entry):
    with (LOG / name).open("a") as log:
        log.write(json.dumps(entry) + "\n")


def raise_alerts(event):
    now = time.time()
    for title, what, often, within, by in ALERTS:
        if event["what"] == what:
            times = seen[title, str(event.get(by, ""))]
            times.append(now)
            while times[0] < now - within:
                times.popleft()
            if len(times) >= often:
                write("alerts.jsonl", {"time": event["time"], "title": title, by: event.get(by, ""), "events": len(times)})
                times.clear()


class Store(BaseHTTPRequestHandler):
    def give(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def caller(self):
        certificate = self.connection.getpeercert()
        return SHOP if ("URI", SHOP) in certificate.get("subjectAltName", ()) else person(certificate)

    def picture(self):
        found = re.fullmatch(r"/([0-9a-f]{32}\.(png|jpeg))", self.path)
        return PICTURES / found[1] if found else None

    def do_PUT(self):
        place, size = self.picture(), int(self.headers.get("Content-Length") or 0)
        if KIND != "pictures" or self.caller() != SHOP or not place or not 0 < size <= 1_000_000:
            return self.give(403)
        try:
            with os.fdopen(os.open(place, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440), "wb") as file:
                file.write(self.rfile.read(size))
        except FileExistsError:
            return self.give(409)
        self.give(201)

    def do_GET(self):
        place = self.picture()
        if KIND != "pictures" or self.caller() != SHOP or not place:
            return self.give(403)
        self.give(200, place.read_bytes()) if place.is_file() else self.give(404)

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        if KIND != "events" or self.caller() != SHOP or size > 4000:
            return self.give(403)
        event = json.loads(self.rfile.read(size))
        with lock:
            write("events.jsonl", event)
            raise_alerts(event)
        self.give(200, b"{}")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/store.pem", "/keys/store-key.pem")
    context.load_verify_locations("/lab/trust.pem")
    context.verify_mode, context.minimum_version = ssl.CERT_REQUIRED, ssl.TLSVersion.TLSv1_3
    server = ThreadingHTTPServer(("", 8443), Store)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print(f"the store for {KIND} is ready", flush=True)
    sys.exit(server.serve_forever())
