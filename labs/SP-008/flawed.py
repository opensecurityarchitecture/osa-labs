"""A copy of the shop with the hole of ideas/join-the-text.json in it, so that a tool can show that it finds one. It keeps its data in memory and runs only while a test needs it."""

import json
import sys
import types
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, "/seed")
text = Path("/seed/shopfront.py").read_text()
for find, put in json.loads(Path("/ideas/join-the-text.json").read_text())["files"]["shopfront.py"]:
    assert text.count(find) == 1, "the shop has changed since this idea was written"
    text = text.replace(find, put)
code = sys.modules["shopfront"] = types.ModuleType("shopfront")
exec(compile(text, "shopfront.py", "exec"), code.__dict__)
import tests  # noqa: E402  the build's stand-in for the platform

shop = code.Shop(tests.House(), lambda: 1_800_000_000)


class Door(BaseHTTPRequestHandler):
    def do_GET(self):
        where = urllib.parse.urlsplit(self.path)
        try:
            got = shop.answer(code.Request("GET", where.path, dict(urllib.parse.parse_qsl(where.query)), {}, b"", self.client_address[0]))
        except Exception as error:   # as an attacker would like it: the database's own words
            got = code.page("Something went wrong", f"<p>{type(error).__name__}: {error}</p>", 500)
        self.send_response(got.code)
        for name, value in {**got.headers, "Content-Length": str(len(got.body))}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(got.body)

    def log_message(self, *args):
        pass


print("the flawed copy is ready", flush=True)
HTTPServer(("", 8080), Door).serve_forever()
