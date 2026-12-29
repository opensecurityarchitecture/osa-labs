#!/usr/bin/env python3
"""A customer's browser, for a terminal. It keeps your name, your cookie and your authenticator app in /device.

  visit                        the front page
  visit join lea               become a customer. The password is made here, and the app is set up
  visit in | out               sign in with the password and the app's code, and sign out
  visit buy 1 2                buy two of product 1
  visit orders | order 7       your orders, or one of them
  visit say "text"             leave a comment on the front page
  visit picture FILE           send a picture
  visit search "text"
  visit raw METHOD PATH [name=value …]     one request as it is, and the whole answer. `--cookie X` sends another cookie, `--as KIND` another content type
"""

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SHOP, DEVICE = "https://store.osa.test:8443", Path("/device/shop.json")


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile="/lab/ca.pem")), Stay)


def mine():
    return json.loads(DEVICE.read_text()) if DEVICE.exists() else {}


def keep(**what):
    DEVICE.write_text(json.dumps({**mine(), **what}))


def ask(method, path, data=None, kind="application/x-www-form-urlencoded", cookie=None, origin=SHOP):
    headers = {"User-Agent": "visit", **({"Origin": origin} if method == "POST" else {}), **({"Content-Type": kind} if data is not None else {})}
    cookie = mine().get("cookie") if cookie is None else cookie
    if cookie:
        headers["Cookie"] = cookie
    request = urllib.request.Request(SHOP + path, method=method, data=data, headers=headers)
    try:
        with OPENER.open(request, timeout=20) as got:
            return got.status, dict(got.headers), got.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


def form(path, **fields):
    return ask("POST", path, urllib.parse.urlencode(fields).encode())


def show(answer):
    code, headers, body = answer
    if code == 303:
        return show(ask("GET", headers["Location"]))
    if "text/html" not in headers.get("Content-Type", ""):
        print(f"{code}  {headers.get('Content-Type')}, {len(body)} bytes")
        return code
    text = re.sub(r"<style.*?</style>|<title>.*?</title>", "", body.decode(errors="replace"), flags=re.S)
    for tag, put in ((r'<img [^>]*src="([^"]*)"[^>]*>', r"picture at \1"), (r"<li>", "\n  - "), (r"</?(h1|p|ul)[^>]*>", "\n"), (r"<[^>]*>", ""), (r"\n\s*\n+", "\n")):
        text = re.sub(tag, put, text)
    print(f"{code}  {html.unescape(text).strip()}")
    return code


def code_now():
    """The app's next unused code. The shop takes the one before and the one after as well."""
    me = mine()
    step = max(int(time.time()) // 30, me.get("used", 0) + 1)
    if step > int(time.time()) // 30 + 1:
        print("waiting for the app's next code", file=sys.stderr)
        time.sleep((step - 1) * 30 - time.time() + 0.5)
    keep(used=step)
    digest = hmac.new(base64.b32decode(me["second"]), struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def join(name, password=None):
    password = password or secrets.token_urlsafe(15)
    answer = form("/sign-up", name=name, password=password)
    if answer[0] != 200:
        return show(answer)
    DEVICE.write_text(json.dumps({"name": name, "password": password, "second": re.search(rb"<code>(\w+)</code>", answer[2])[1].decode()}))
    print(f"200  {name} is a customer now, and the app is set up")
    return enter()


def enter():
    me = mine()
    if not me:
        sys.exit("join first: visit join lea")
    answer = form("/sign-in", name=me["name"], password=me["password"], code=code_now())
    if answer[0] == 303:
        keep(cookie=answer[1]["Set-Cookie"].split(";")[0])
        answer = ask("GET", "/orders")
    return show(answer)


def leave():
    answer = ask("POST", "/sign-out", b"")
    keep(cookie="")
    return show(answer)


def picture(path):
    edge, data = secrets.token_hex(8), Path(path).read_bytes()
    body = f'--{edge}\r\nContent-Disposition: form-data; name="file"; filename="{Path(path).name}"\r\nContent-Type: image/png\r\n\r\n'.encode() + data + f"\r\n--{edge}--\r\n".encode()
    return show(ask("POST", "/pictures", body, f"multipart/form-data; boundary={edge}"))


def raw(method, path, *fields):
    fields, cookie, kind = list(fields), None, "application/x-www-form-urlencoded"
    if "--cookie" in fields:
        at = fields.index("--cookie")
        cookie, fields = fields[at + 1], fields[:at] + fields[at + 2:]
    if "--as" in fields:
        at = fields.index("--as")
        kind, fields = fields[at + 1], fields[:at] + fields[at + 2:]
    data = urllib.parse.urlencode([tuple(f.split("=", 1)) for f in fields]).encode() if fields or method == "POST" else None
    code, headers, body = ask(method, path, data, kind, cookie)
    print(json.dumps({"code": code, "headers": headers, "body": body.decode(errors="replace")}))


COMMANDS = {"join": join, "in": enter, "out": leave, "buy": lambda product, many="1": show(form("/orders", product=product, many=many)), "orders": lambda: show(ask("GET", "/orders")),
            "order": lambda n: show(ask("GET", f"/orders/{urllib.parse.quote(n)}")), "say": lambda said: show(form("/comments", said=said)), "picture": picture,
            "search": lambda q: show(ask("GET", "/search?" + urllib.parse.urlencode({"q": q}))), "raw": raw}
if __name__ == "__main__":
    words = sys.argv[1:]
    try:
        if not words:
            show(ask("GET", "/"))
        elif words[0] in COMMANDS:
            COMMANDS[words[0]](*words[1:])
        else:
            sys.exit(__doc__.strip())
    except TypeError:
        sys.exit(__doc__.strip())
    except OSError as error:
        sys.exit(f"the shop doesn't answer: {error}")
