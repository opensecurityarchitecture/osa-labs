"""Keeps the events Falco sends, outside the cluster, one JSON line each."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        line = self.rfile.read(int(self.headers.get("Content-Length", 0))).replace(b"\n", b" ")
        with open("/events/falco.jsonl", "ab") as out:
            out.write(line + b"\n")
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("", 8080), Handler).serve_forever()
