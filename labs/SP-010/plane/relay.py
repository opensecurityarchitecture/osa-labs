#!/usr/local/bin/python
"""
Kit's copy of the sign-in page. It stands on an address that looks like ours, login.labs.test, and passes everything on to the real one, so it shows the real page.
A password or a code that somebody types here goes through, and Kit is in. A passkey doesn't.
"""

import sys
import urllib.parse

from common import serve
from device import Browser

REAL, COPY = "login.osa.test", "login.labs.test"


def main():
    behind = Browser()   # Kit's own browser, which talks to the real page

    def answer(call):
        if call.method == "POST":
            status, at, page = behind.load(f"https://{REAL}:8443{call.path}?{urllib.parse.urlencode(call.query)}", call.body)
        else:
            behind.cookies.clear()
            status, at, page = behind.load("https://expenses.osa.test:8443/")
        print("Kit is in" if at.startswith("https://expenses.") and status == 200 else f"somebody is at {call.path[:60]}, and the real page says {status}", flush=True)
        # With --rename the page asks for a passkey of the copy's own address. Without it, the page asks for ours
        return status, page.replace(REAL, COPY) if "--rename" in sys.argv else page.replace(f"https://{REAL}", f"https://{COPY}"), {"Content-Type": "text/html"}
    print("the copy is ready", flush=True)
    serve(answer, pair=("/keys/server.pem", "/keys/server-key.pem"), callers="/lab/ca.pem", known=None, forms=True)


main()
