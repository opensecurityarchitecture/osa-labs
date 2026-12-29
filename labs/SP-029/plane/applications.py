"""
The applications. They listen on their own machine alone, where the connector is, and take the person from it. `plans` holds nothing itself: it asks the data service,
as itself and with the person's grant.
"""

import json
import os
import ssl
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from common import PAIR, No, keep_fresh, stamp

DATA, APPS = "https://plans-data.osa.test:8443", os.environ["APPS"].split()
news = [{"at": "2026-12-01", "text": "The new warehouse opens in May"}]


def data(path, grant, body=None):
    context = ssl.create_default_context(cafile="/lab/identity-root.pem")
    context.load_cert_chain(*PAIR)
    request = urllib.request.Request(DATA + path, method="POST" if body is not None else "GET", data=json.dumps(body).encode() if body is not None else None, headers={"Authorization": f"Grant {grant}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=10) as got:
            return json.loads(got.read())
    except urllib.error.HTTPError as error:
        raise No(error.code, json.loads(error.read() or b"{}").get("why", "")) from None


def slowly(name):   # a large file on a slow line: ten minutes of it
    for n in range(1200):
        yield f"{name} page {n + 1}\n".encode().ljust(4096, b".")
        time.sleep(0.5)


def answer(method, path, head, body):
    app, _, rest = path.strip("/").partition("/")
    who = head.get("X-Person")
    if app not in APPS or not who:
        raise No(404, "there is no such page")
    if rest == "who":
        return {"app": app, "you": who, "said about you": {k: v for k, v in head.items() if k.lower().startswith("x-") and k.lower() != "x-grant"}}
    if rest.endswith("drawing") and method == "GET":
        if app == "plans":
            data("/" + rest.split("/")[0], head["X-Grant"])   # the data service decides about the record
        return slowly(f"{app}/{rest}")
    if app == "plans":
        return data("/" + rest, head["X-Grant"], body if method == "POST" else None)
    if app == "repairs":
        return {"app": app, "you": who, "at": stamp(), "the platform": "the tools to repair it are here"}
    if method == "POST":
        news.insert(0, {"at": stamp()[:10], "text": str(body["text"])[:200], "by": who})
    return {"app": app, "you": who, "news": news[:10]}


class Handler(BaseHTTPRequestHandler):
    def work(self):
        try:
            text = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            code, said = 200, answer(self.command, self.path, self.headers, json.loads(text) if text else {})
        except No as no:
            code, said = no.code, {"why": no.why}
        except (KeyError, ValueError, TypeError):
            code, said = 400, {"why": "that isn't a request this application knows"}
        except OSError as error:
            print("error:", type(error).__name__, flush=True)
            code, said = 503, {"why": "the data service doesn't answer"}
        whole = None if hasattr(said, "__next__") else json.dumps(said, indent=1).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream" if whole is None else "application/json")
        if whole is not None:
            self.send_header("Content-Length", str(len(whole)))
        self.end_headers()
        for piece in said if whole is None else (whole,):
            self.wfile.write(piece)
    do_GET = do_POST = work

    def log_message(self, *_):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):   # a download that was stopped ends here
        pass


if __name__ == "__main__":
    if "plans" in APPS:
        keep_fresh()
    print("applications are ready", flush=True)
    Server(("127.0.0.1", 8080), Handler).serve_forever()
