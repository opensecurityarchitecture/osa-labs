"""One small service that plays three parts: web, orders and records. All of its data is made up."""
import json, os, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = os.environ["ROLE"]
NEXT = os.environ.get("NEXT", "")


def answer():
    if ROLE == "records":
        import pg8000.native
        password = open("/run/secrets/db/password").read().strip()
        db = pg8000.native.Connection("records", host=os.environ["DB_HOST"], database="records", password=password, timeout=5)
        try:
            return {"records": db.run("select count(*) from customer")[0][0]}
        finally:
            db.close()
    return {ROLE: json.load(urllib.request.urlopen(NEXT, timeout=6))}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        code, body = 200, {"ok": True}
        if self.path != "/healthz":
            try:
                body = answer()
            except Exception as error:
                code, body = 502, {ROLE: type(error).__name__}
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("", 8080), Handler).serve_forever()
