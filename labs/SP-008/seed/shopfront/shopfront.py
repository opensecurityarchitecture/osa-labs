"""The shop's website: products, orders, comments and pictures, for customers who sign in.

ROUTES is the whole surface. Each route has an entry in threat-model.json, and the build fails on one that hasn't. What the platform supplies (the
database account, the secret for sessions, the file store, the event log) comes in from outside, so this code holds no password and no key.
"""

import base64
import email.parser
import email.policy
import hashlib
import hmac
import html
import re
import secrets
import struct
import time
import urllib.parse

IDLE, LONGEST = 15 * 60, 8 * 3600   # a session ends after 15 quiet minutes, and after a working day in any case
FREE_TRIES, LONGEST_WAIT = 5, 15 * 60
LARGEST_FORM, LARGEST_PICTURE = 16_384, 1_000_000
NAME, SAME = re.compile(r"[a-z][a-z0-9]{1,19}"), "That name and password don't go together, or it's too soon to try again."
COOKIE = "__Host-session"


class Stop(Exception):
    """An answer that ends the request: the code, and what the visitor may know about it."""

    def __init__(self, code, text, **headers):
        super().__init__(text)
        self.code, self.text, self.headers = code, text, headers


class Request:
    def __init__(self, method, path, query, headers, body, client):
        self.method, self.path, self.query, self.headers, self.body, self.client = method, path, query, headers, body, client
        self.customer = None

    def text(self, fields):
        """A character that no keyboard types has no place in a field, and the database would stumble over the first of them."""
        if any(ord(c) < 32 and c not in "\n\r\t" for v in fields.values() for c in v):
            raise Stop(400, "That has characters in it that the shop can't read.")
        return fields

    def form(self):
        if self.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
            raise Stop(415, "This page takes a form.")
        return self.text({k: v[0] for k, v in urllib.parse.parse_qs(self.body.decode("utf-8", "strict"), max_num_fields=10).items()})

    def cookie(self):
        found = [c.split("=", 1)[1] for c in self.headers.get("cookie", "").split("; ") if c.startswith(COOKIE + "=")]
        return found[0] if len(found) == 1 else None


# Passwords and codes

def hashed(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    return base64.b64encode(salt + hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)).decode()


def matches(password, stored):
    raw = base64.b64decode(stored)
    return hmac.compare_digest(hashed(password, raw[:16]), stored)


def code_of(secret, when):
    """The six digits that an authenticator app shows (RFC 6238)."""
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(when) // 30), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


NOBODY = hashed(secrets.token_hex(16))   # compared when there is no such customer, so that both answers take as long


class Shop:
    """house: what the platform gives. run(sql, **values), session_key(), event(what, **about), keep(name, data), fetch(name), breached."""

    def __init__(self, house, now=time.time):
        self.house, self.now = house, now

    # Sessions. The database has a keyed hash of each id, so a copy of the table opens no session, and a new key ends all of them

    def key(self, token):
        return hmac.new(self.house.session_key(), token.encode(), hashlib.sha256).hexdigest()

    def signed_in(self, request):
        token, now = request.cookie(), int(self.now())
        if not token:
            return None
        found = self.house.run("SELECT c.id, c.name, s.started, s.seen FROM session s JOIN customer c ON c.id = s.customer WHERE s.id = :id", id=self.key(token))
        if not found or now - found[0][3] > IDLE or now - found[0][2] > LONGEST:
            return None
        self.house.run("UPDATE session SET seen = :now WHERE id = :id", now=now, id=self.key(token))
        return {"id": found[0][0], "name": found[0][1]}

    def start(self, customer):
        token, now = secrets.token_urlsafe(32), int(self.now())
        self.house.run("INSERT INTO session (id, customer, started, seen) VALUES (:id, :customer, :now, :now)", id=self.key(token), customer=customer, now=now)
        return f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax"

    # Pages

    def home(self, request):
        products = self.house.run("SELECT id, name, price FROM product ORDER BY name")
        comments = self.house.run("SELECT c.name, m.said FROM comment m JOIN customer c ON c.id = m.customer ORDER BY m.id DESC LIMIT 20")
        return page("The shop", part("ul", [f"{name} {int(price) / 100:.2f}" for _, name, price in products]), part("ul", [f"{who}: {said}" for who, said in comments]))

    def search(self, request):
        words = request.text(request.query).get("q", "")[:60]
        found = self.house.run("SELECT name, price FROM product WHERE lower(name) LIKE '%' || lower(:words) || '%' ORDER BY name", words=words)
        return page(f"Products with {words}", part("ul", [f"{name} {int(price) / 100:.2f}" for name, price in found]))

    def sign_up(self, request):
        form = request.form()
        name, password = form.get("name", ""), form.get("password", "")
        if not NAME.fullmatch(name):
            raise Stop(400, "A name has 2 to 20 small letters and digits.")
        if not 12 <= len(password) <= 128:
            raise Stop(400, "A password has 12 to 128 characters.")
        if password.lower() in self.house.breached or name in password.lower():
            raise Stop(400, "That password is on a list of leaked ones, or has your name in it. Choose another.")
        if self.house.run("SELECT id FROM customer WHERE name = :name", name=name):
            raise Stop(409, "That name is taken.")
        second = base64.b32encode(secrets.token_bytes(20)).decode()
        self.house.run("INSERT INTO customer (name, password, second, failed, wait_until) VALUES (:name, :password, :second, 0, 0)", name=name, password=hashed(password), second=second)
        self.house.event("signed up", customer=name, client=request.client)
        return page("Welcome", f"<p>Put this in your authenticator app: <code>{second}</code></p>")

    def sign_in(self, request):
        form, now = request.form(), int(self.now())
        name, password, code = form.get("name", "")[:20], form.get("password", "")[:128], form.get("code", "")
        found = self.house.run("SELECT id, password, second, failed, wait_until, last_code FROM customer WHERE name = :name", name=name)
        ident, stored, second, failed, wait_until, last = found[0] if found else (None, NOBODY, "", 0, 0, 0)
        fits = matches(password, stored)
        step = next((now // 30 + n for n in (0, -1, 1) if second and hmac.compare_digest(code_of(second, now + 30 * n), code)), None)
        if ident and fits and step and step > (last or 0) and now >= wait_until:   # a code works once
            self.house.run("UPDATE customer SET failed = 0, wait_until = 0, last_code = :step WHERE id = :id", step=step, id=ident)
            if old := request.cookie():
                self.house.run("DELETE FROM session WHERE id = :id", id=self.key(old))
            self.house.event("signed in", customer=name, client=request.client)
            return Answer(303, "", {"Location": "/orders", "Set-Cookie": self.start(ident)})
        if ident and now >= wait_until:
            wait = min(2 ** (failed + 1 - FREE_TRIES), LONGEST_WAIT) if failed + 1 >= FREE_TRIES else 0
            self.house.run("UPDATE customer SET failed = failed + 1, wait_until = :until WHERE id = :id", until=now + wait, id=ident)
        self.house.event("sign-in failed", customer=name if ident else "unknown", client=request.client, waiting=bool(ident and now < wait_until))
        raise Stop(403, SAME)

    def sign_out(self, request):
        self.house.run("DELETE FROM session WHERE id = :id", id=self.key(request.cookie()))
        return Answer(303, "", {"Location": "/", "Set-Cookie": f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"})

    def orders(self, request):
        mine = self.house.run("SELECT id, what, total FROM purchase WHERE customer = :me ORDER BY id", me=request.customer["id"])
        return page("Your orders", part("ul", [f"{ident}: {what} {int(total) / 100:.2f}" for ident, what, total in mine]))

    def buy(self, request):
        """The price comes from the shop, never from the form."""
        form = request.form()
        many, found = whole(form.get("many", "1")), self.house.run("SELECT name, price FROM product WHERE id = :id", id=whole(form.get("product", "")))
        if not found or not 1 <= many <= 20:
            raise Stop(400, "Choose a product, and 1 to 20 of it.")
        name, price = found[0]
        self.house.run("INSERT INTO purchase (customer, what, total) VALUES (:me, :what, :total)", me=request.customer["id"], what=f"{many} {name}", total=many * int(price))
        return Answer(303, "", {"Location": "/orders"})

    def order(self, request):
        ident = whole(request.path.rsplit("/", 1)[1])
        found = self.house.run("SELECT id, what, total FROM purchase WHERE id = :id AND customer = :me", id=ident, me=request.customer["id"])
        if not found:   # the same answer whether it's somebody else's or nobody's
            self.house.event("access denied", customer=request.customer["name"], client=request.client, asked=f"order {ident}")
            raise Stop(404, "There's no such order.")
        return page(f"Order {ident}", part("ul", [f"{found[0][1]} {int(found[0][2]) / 100:.2f}"]))

    def comment(self, request):
        said = request.form().get("said", "").strip()
        if not 1 <= len(said) <= 500:
            raise Stop(400, "A comment has 1 to 500 characters.")
        self.house.run("INSERT INTO comment (customer, said) VALUES (:me, :said)", me=request.customer["id"], said=said)
        return Answer(303, "", {"Location": "/"})

    def picture(self, request):
        data = upload(request)
        kind = kind_of(data)
        if not kind or EICAR in data:
            self.house.event("upload refused", customer=request.customer["name"], client=request.client, size=len(data))
            raise Stop(400, "The shop takes PNG and JPEG pictures.")
        name = secrets.token_hex(16) + "." + kind
        self.house.keep(name, data)
        self.house.run("INSERT INTO picture (name, customer) VALUES (:name, :me)", name=name, me=request.customer["id"])
        return page("Thank you", f'<img alt="Your picture" src="/pictures/{name}">')

    def show_picture(self, request):
        name = request.path.rsplit("/", 1)[1]
        if not re.fullmatch(r"[0-9a-f]{32}\.(png|jpeg)", name) or not self.house.run("SELECT name FROM picture WHERE name = :name", name=name):
            raise Stop(404, "There's no such picture.")
        return Answer(200, self.house.fetch(name), {"Content-Type": f"image/{name.rsplit('.', 1)[1]}", "Content-Security-Policy": "default-src 'none'; sandbox"})

    # The one way in

    def answer(self, request):
        try:
            for (method, pattern), (name, who) in ROUTES.items():
                if method == request.method and re.fullmatch(pattern, request.path):
                    if method == "POST" and request.headers.get("origin") != self.house.address:   # a form on another site can't act for our customer
                        raise Stop(403, "This form comes from another site.")
                    if who == "customer" and not (customer := self.signed_in(request)):
                        self.house.event("access denied", customer="nobody", client=request.client, asked=request.path[:60])
                        raise Stop(403, "Sign in first.")
                    request.customer = customer if who == "customer" else None
                    return getattr(self, name)(request)
            raise Stop(404, "There's no such page.")
        except Stop as stop:
            return page("Sorry", f"<p>{html.escape(stop.text)}</p>", stop.code)
        except UnicodeDecodeError:
            return page("Sorry", "<p>That isn't text.</p>", 400)


# Deny by default: a path that isn't here has no page, and each entry says who may use it
ROUTES = {
    ("GET", "/"): ("home", "everybody"),
    ("GET", "/search"): ("search", "everybody"),
    ("POST", "/sign-up"): ("sign_up", "everybody"),
    ("POST", "/sign-in"): ("sign_in", "everybody"),
    ("POST", "/sign-out"): ("sign_out", "customer"),
    ("GET", "/orders"): ("orders", "customer"),
    ("POST", "/orders"): ("buy", "customer"),
    ("GET", r"/orders/[0-9]{1,9}"): ("order", "customer"),
    ("POST", "/comments"): ("comment", "customer"),
    ("POST", "/pictures"): ("picture", "customer"),
    ("GET", r"/pictures/[^/]{1,60}"): ("show_picture", "everybody"),
}


class Answer:
    def __init__(self, code, body, headers=None):
        self.code, self.body = code, body if isinstance(body, bytes) else body.encode()
        self.headers = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
                        "Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", **(headers or {})}


def page(title, *parts, code=200):
    if parts and isinstance(parts[-1], int):
        *parts, code = parts
    nonce = secrets.token_urlsafe(16)
    body = f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>{html.escape(title)}</title><style nonce="{nonce}">body {{ font: 1rem system-ui; margin: 2rem auto; max-width: 40rem }}</style>
<h1>{html.escape(title)}</h1>{''.join(parts)}</html>"""
    policy = f"default-src 'none'; style-src 'nonce-{nonce}'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    return Answer(code, body, {"Content-Security-Policy": policy})


def part(kind, lines):
    """Whatever a customer typed becomes text here, never markup."""
    return f"<{kind}>" + "".join(f"<li>{html.escape(str(line))}</li>" for line in lines) + f"</{kind}>"


def whole(text):
    if not re.fullmatch(r"[0-9]{1,9}", text):
        raise Stop(400, "That isn't a number the shop knows.")
    return int(text)


EICAR = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


def upload(request):
    kind = request.headers.get("content-type", "")
    if not kind.startswith("multipart/form-data"):
        raise Stop(415, "This page takes a picture.")
    message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(b"Content-Type: " + kind.encode() + b"\r\n\r\n" + request.body)
    files = [p for p in message.iter_parts() if p.get_filename()] if message.is_multipart() else []
    if len(files) != 1:
        raise Stop(400, "Send one picture.")
    return files[0].get_payload(decode=True)   # its name and the type it claims are left behind


def kind_of(data):
    """The type is what the content says. The end has to be there too, so nothing is tied on behind a picture."""
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR" and data[-8:-4] == b"IEND" and all(0 < n <= 4000 for n in struct.unpack(">II", data[16:24])):
        return "png"
    if data[:3] == b"\xff\xd8\xff" and data[-2:] == b"\xff\xd9":
        return "jpeg"
    return None
