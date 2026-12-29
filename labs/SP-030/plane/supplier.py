"""A supplier on the lab's internet. It answers as it should, and on request as it shouldn't: too much, too slowly, of another kind, or with an address of ours to go to."""

import json
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PICTURE = b"\x89PNG\r\n\x1a\n" + b"a parcel at a door" * 40
KEY = Path("/keys/ours").read_text().strip()   # the one that this supplier gave to us
RATES = {"CHF": 0.94, "GBP": 0.79, "USD": 1.08, "XXA": "0.94", "XXB": -3}   # the last two are there to be refused


class Supplier(BaseHTTPRequestHandler):
    timeout = 20

    def give(self, code, data, kind="application/json", **more):
        self.send_response(code)
        for name, value in {"Content-Type": kind, "Content-Length": str(len(data)), **more}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, rest = self.path.strip("/").partition("/")
        if path == "rates" and self.headers.get("Authorization") != "Bearer " + KEY:
            self.give(401, b"{}")
        elif path == "pictures":
            self.give(200, PICTURE, "image/png")
        elif path == "large":
            self.give(200, b"x" * 300000, "image/png")
        elif path == "page":
            self.give(200, b"<script>alert(1)</script>", "text/html")
        elif path == "elsewhere":
            self.give(302, b"", Location="http://169.254.169.254/latest/meta-data/")
        elif path == "slow":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.end_headers()
            for _ in range(15):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(1)
        elif path == "rates" and rest in RATES:
            self.give(200, json.dumps({"rate": RATES[rest]}).encode())
        elif path == "rates" and rest == "XXC":
            self.give(200, b'{"rate": 1, "note": "' + b"x" * 100000 + b'"}')
        else:
            self.give(404, b"{}")

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/supplier.pem", "/keys/supplier-key.pem")
    server = ThreadingHTTPServer(("", 8443), Supplier)
    server.daemon_threads = True
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print("supplier is ready", flush=True)
    server.serve_forever()
