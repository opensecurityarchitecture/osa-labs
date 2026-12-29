"""The build's tests: who may see what, and what the shop does with hostile input. They run on a clean machine, with SQLite in the database's place."""

import re
import sqlite3
import struct
import unittest
import urllib.parse
import zlib
from pathlib import Path

import shopfront
from shopfront import Request, Shop, code_of

HOSTILE = ["'", "\"", "';--", "' OR '1'='1", "1; DROP TABLE customer", "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "../../etc/passwd", "%00", "{{7*7}}", "${7*7}", "\\"]


class House:
    """What the platform gives, in memory."""
    address, breached = "https://store.test", {"correcthorsebatterystaple"}

    def __init__(self):
        self.db, self.events, self.files, self.secret = sqlite3.connect(":memory:"), [], {}, b"one"
        self.db.executescript((Path(__file__).parent / "schema.sql").read_text().replace("GENERATED ALWAYS AS IDENTITY", "").replace("integer PRIMARY KEY", "INTEGER PRIMARY KEY"))
        self.db.execute("INSERT INTO product (name, price) VALUES ('tea', 240)")

    def run(self, sql, **values):
        return self.db.execute(sql, values).fetchall()

    def session_key(self):
        return self.secret

    def event(self, what, **about):
        self.events.append({"what": what, **about})

    def keep(self, name, data):
        self.files[name] = data

    def fetch(self, name):
        return self.files[name]


def png(width=2, height=2):
    piece = lambda kind, data: struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))   # noqa: E731
    return b"\x89PNG\r\n\x1a\n" + piece(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)) + piece(b"IDAT", zlib.compress(b"\0\0\0" * height)) + piece(b"IEND", b"")


class Tests(unittest.TestCase):
    def setUp(self):
        self.time, self.house = 1_800_000_000, House()
        self.shop, self.second = Shop(self.house, lambda: self.time), {}

    def ask(self, method, path, form=None, cookie=None, body=None, kind="application/x-www-form-urlencoded", origin="https://store.test"):
        where = urllib.parse.urlsplit(path)
        headers = {"content-type": kind, "origin": origin, **({"cookie": cookie} if cookie else {})}
        got = self.shop.answer(Request(method, where.path, dict(urllib.parse.parse_qsl(where.query)), headers, body if body is not None else urllib.parse.urlencode(form or {}).encode(), "192.0.2.1"))
        return got.code, got.body.decode(errors="replace"), got.headers

    def join(self, name, password="a long enough phrase"):
        code, text, _ = self.ask("POST", "/sign-up", {"name": name, "password": password})
        self.assertEqual(code, 200, text)
        self.second[name] = re.search(r"<code>(\w+)</code>", text)[1]
        return self.sign_in(name, password)[2]["Set-Cookie"].split(";")[0]

    def sign_in(self, name, password="a long enough phrase", code=None):
        self.time += 30
        return self.ask("POST", "/sign-in", {"name": name, "password": password, "code": code or code_of(self.second.get(name, "AAAA"), self.time)})

    def test_nobody_reads_another_customers_order(self):
        lea, max_ = self.join("lea"), self.join("max")
        self.assertEqual(self.ask("POST", "/orders", {"product": "1", "many": "2"}, lea)[0], 303)
        self.assertEqual(self.ask("GET", "/orders/1", cookie=lea)[0], 200)
        theirs, none = self.ask("GET", "/orders/1", cookie=max_), self.ask("GET", "/orders/999", cookie=max_)
        self.assertEqual((theirs[0], none[0]), (404, 404))
        self.assertEqual(re.sub(r"nonce[=-]\S+", "", theirs[1]), re.sub(r"nonce[=-]\S+", "", none[1]))
        self.assertNotIn("tea", self.ask("GET", "/orders", cookie=max_)[1])
        self.assertIn({"what": "access denied", "customer": "max", "client": "192.0.2.1", "asked": "order 1"}, self.house.events)

    def test_the_price_comes_from_the_shop(self):
        lea = self.join("lea")
        self.ask("POST", "/orders", {"product": "1", "many": "2", "price": "1", "total": "1"}, lea)
        self.assertIn("2 tea 4.80", self.ask("GET", "/orders", cookie=lea)[1])
        for many in ("0", "-1", "21", "1e3", "\u0663", ""):
            self.assertEqual(self.ask("POST", "/orders", {"product": "1", "many": many}, lea)[0], 400 if many else 303, many)

    def test_every_customer_route_needs_a_session(self):
        for (method, pattern), (_, who) in shopfront.ROUTES.items():
            if who == "customer":
                self.assertEqual(self.ask(method, pattern.replace("[0-9]{1,9}", "1"))[0], 403, pattern)

    def test_a_path_that_nobody_listed_has_no_page(self):
        for path in ("/admin", "/orders/1/edit", "/.git/config", "/pictures/../shopfront.py", "/orders/1%00", "//orders"):
            self.assertEqual(self.ask("GET", path)[0], 404, path)
        self.assertEqual(self.ask("DELETE", "/orders/1")[0], 404)

    def test_hostile_text_stays_text(self):
        lea = self.join("lea")
        for text in HOSTILE:
            self.assertEqual(self.ask("POST", "/comments", {"said": text}, lea)[0], 303, text)
            code, body, _ = self.ask("GET", "/search?" + urllib.parse.urlencode({"q": text}))
            self.assertEqual(code, 200, text)
            self.assertNotIn("tea", body, text)
            self.assertEqual(self.ask("POST", "/sign-in", {"name": text, "password": text, "code": text})[0], 403, text)
        home = self.ask("GET", "/")[1]
        self.assertNotRegex(home, r"<script|<img")
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", home)

    def test_characters_that_nobody_types_are_refused(self):
        lea = self.join("lea")
        self.assertEqual(self.ask("GET", "/search?q=tea%00")[0], 400)
        self.assertEqual(self.ask("POST", "/comments", {"said": "tea\x00"}, lea)[0], 400)
        self.assertEqual(self.ask("POST", "/comments", body=b"said=\xff\xfe", cookie=lea)[0], 400)
        self.assertEqual(self.ask("POST", "/comments", body=b"said=%ff", cookie=lea)[0], 303)   # a mark stands where the broken character was
        self.assertEqual(self.ask("POST", "/sign-in", {"name": "lea\x01", "password": "x", "code": "1"})[0], 400)

    def test_a_session_is_new_each_time_and_ends(self):
        first = self.join("lea")
        second = self.sign_in("lea")[2]["Set-Cookie"]
        self.assertNotEqual(first, second.split(";")[0])
        for word in ("__Host-", "Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
            self.assertIn(word, second)
        cookie = second.split(";")[0]
        self.assertEqual(self.ask("GET", "/orders", cookie=cookie)[0], 200)
        self.assertEqual(self.ask("POST", "/sign-out", cookie=cookie)[0], 303)
        self.assertEqual(self.ask("GET", "/orders", cookie=cookie)[0], 403)
        self.assertEqual(self.ask("GET", "/orders", cookie=first)[0], 200)
        self.time += 901
        self.assertEqual(self.ask("GET", "/orders", cookie=first)[0], 403)

    def test_a_new_secret_ends_every_session(self):
        lea = self.join("lea")
        self.house.secret = b"two"
        self.assertEqual(self.ask("GET", "/orders", cookie=lea)[0], 403)

    def test_guessing_gets_slower(self):
        self.join("lea")
        right = lambda: self.ask("POST", "/sign-in", {"name": "lea", "password": "a long enough phrase", "code": code_of(self.second["lea"], self.time)})[0]   # noqa: E731
        for n in range(1, 11):   # each as soon as the shop looks at the next one
            self.time += 2 ** (n - 6) if n > 5 else 0
            self.assertEqual(self.ask("POST", "/sign-in", {"name": "lea", "password": "a wrong long phrase", "code": "000000"})[0], 403)
        self.time += 31
        self.assertEqual(right(), 403)   # the tenth wrong try costs 32 seconds, and the right password doesn't shorten them
        self.time += 1
        self.assertEqual(right(), 303)

    def test_a_code_works_once(self):
        self.join("lea")
        code = code_of(self.second["lea"], self.time + 30)
        self.assertEqual(self.sign_in("lea", code=code)[0], 303)
        self.time -= 30
        self.assertEqual(self.sign_in("lea", code=code)[0], 403)

    def test_leaked_and_short_passwords_are_refused(self):
        for password in ("correcthorsebatterystaple", "short", "lea-and-lea-and"):
            self.assertEqual(self.ask("POST", "/sign-up", {"name": "lea", "password": password})[0], 400, password)

    def test_a_form_from_another_site_is_refused(self):
        lea = self.join("lea")
        self.assertEqual(self.ask("POST", "/comments", {"said": "hello"}, lea, origin="https://evil.test")[0], 403)
        self.assertEqual(self.ask("POST", "/comments", {"said": "hello"}, lea, origin="null")[0], 403)

    def send(self, data, name, cookie):
        body = b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name.encode() + b"\"\r\nContent-Type: image/png\r\n\r\n" + data + b"\r\n--x--\r\n"
        return self.ask("POST", "/pictures", cookie=cookie, body=body, kind="multipart/form-data; boundary=x")

    def test_only_pictures_are_kept_and_under_a_new_name(self):
        lea = self.join("lea")
        for data in (b"#!/bin/sh\nid\n", b"<?php system($_GET['c']);", png() + b"<script>alert(1)</script>", png(9000, 9000), shopfront.EICAR, b""):
            self.assertEqual(self.send(data, "holiday.png", lea)[0], 400, data[:20])
        code, body, _ = self.send(png(), "../../shopfront.py", lea)
        self.assertEqual(code, 200)
        path = re.search(r'src="(/pictures/[0-9a-f]{32}\.png)"', body)[1]
        code, _, headers = self.ask("GET", path)
        self.assertEqual((code, headers["Content-Type"], headers["X-Content-Type-Options"]), (200, "image/png", "nosniff"))

    def test_events_hold_no_password_and_no_code(self):
        self.join("lea")
        self.sign_in("lea", "a wrong long phrase")
        told = str(self.house.events)
        self.assertIn("sign-in failed", told)
        for secret in ("phrase", self.second["lea"]):
            self.assertNotIn(secret, told)


if __name__ == "__main__":
    unittest.main()
