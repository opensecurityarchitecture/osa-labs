"""
One copy of the booking service. Two run at each site, from the same code and the same settings.

It writes to the one database that holds the lease, wherever that is. When none does, it reads this site's own copy and refuses every change.
Each booking number starts with the lease number, so two sites can never give out the same one.
"""

import base64
import hashlib
import hmac
import importlib.util
import json
import secrets
import time
from pathlib import Path

import database
import keys
from common import No, load, stamp
from sites import COPY, Records, SITE, call, serve, used

NAME, HERE = f"{SITE}-{COPY}", Path("/site")
records = Records(NAME)
versions = {}


def settings():
    return load(HERE / "settings.json", None) or {}


def version():
    """The version that the release program chose for this copy. In this lab a version is one file."""
    chosen = (HERE / f"{COPY}.version").read_text().strip()
    if chosen not in versions:
        spec = importlib.util.spec_from_file_location(f"v{chosen}".replace(".", "_"), f"/versions/{chosen}.py")
        versions[chosen] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(versions[chosen])
    return chosen, versions[chosen]


def helper(port, path, body):
    return call(f"https://site-help-{SITE}.osa.test:{port}{path}", "POST", body, timeout=2)


def sign_in(ask):
    """Password first, then the code. When the code can't be checked, nobody comes in."""
    name, limit = str(ask.body["name"]), settings()["wrong_passwords"]
    if len(name) > 200:   # nobody here has such a name, and anybody can send one
        raise No(400, "a name has at most 200 letters")
    try:   # the count of wrong passwords protects the service. Without it, people still get in
        if helper(8445, "/count", {"name": name, "limit": limit})["over"]:
            records.tell("sign-in refused", name=name, why="too many wrong passwords", **{"from": ask.client})
            raise No(429, "too many wrong passwords. Try again in a few minutes")
    except OSError:
        records.tell("the count of wrong passwords can't be reached, so sign-in goes on without it")
    row = database.read(lambda db: db.execute("select salt, hash from customers where name = %s", (name,)).fetchone())
    salt, wanted = row or ("00", "")
    if not hmac.compare_digest(hashlib.scrypt(str(ask.body["password"]).encode(), salt=bytes.fromhex(salt), n=2**13, r=8, p=1).hex(), wanted):
        records.tell("sign-in refused", name=name, why="wrong password", **{"from": ask.client})
        try:
            helper(8445, "/wrong", {"name": name})
        except (No, OSError):
            pass
        raise No(401, "that name and password don't go together")
    try:
        good = helper(8444, "/check", {"name": name, "code": str(ask.body.get("code"))})["good"]
    except (No, OSError):
        records.tell("the second check can't be reached, so sign-in is refused", name=name, alert=True)
        raise No(503, "the second check doesn't answer, so nobody can sign in") from None
    if not good:
        records.tell("sign-in refused", name=name, why="wrong code", **{"from": ask.client})
        raise No(401, "that code isn't right")
    text = json.dumps({"name": name, "until": int(time.time()) + 60 * settings()["session_minutes"]})
    records.tell("sign-in", name=name, **{"from": ask.client})
    return {"token": f"{base64.urlsafe_b64encode(text.encode()).decode()}.{keys.sign(text)}", "by": NAME}


def who(ask):
    """Either site can check a session that the other one began, since both hold the signing key."""
    text, _, signature = (ask.token or "").partition(".")
    try:
        text = base64.urlsafe_b64decode(text).decode()
        said = json.loads(text)
    except ValueError:
        raise No(401, "sign in first") from None
    if not keys.genuine(text, signature) or said["until"] < time.time():
        raise No(401, "that session has ended. Sign in again")
    return said["name"]


def book(ask):
    name, nights, request = who(ask), int(ask.body["nights"]), str(ask.body.get("request") or secrets.token_hex(8))
    if not 1 <= nights <= 30:
        raise No(400, "between 1 and 30 nights")
    price, sealed = version()[1].price(nights), keys.seal(str(ask.body.get("note") or ""))

    def work(db):   # the same request twice is the same booking, so a customer or a program may ask again
        db.execute(f"insert into bookings (ref, lease, customer, nights, price, note, request) select l || '-' || nextval('numbers'), l, %s, %s, %s, %s, %s from (select {database.LEASE} as l) x "
                   "on conflict (request) do nothing", (name, nights, price, sealed, request))
        return db.execute("select ref, lease, price from bookings where request = %s", (request,)).fetchone()
    ref, lease, price = database.writes(work)
    records.tell("booking", ref=ref, lease=lease, name=name)
    return {"ref": ref, "nights": nights, "price": price, "by": NAME}


def bookings(ask):
    name = who(ask)
    rows = database.read(lambda db: db.execute("select ref, nights, price, note, paid from bookings where customer = %s order by at desc limit 5", (name,)).fetchall())
    return [{"ref": r, "nights": n, "price": p, "note": keys.unseal(t), "paid": paid} for r, n, p, t, paid in rows]


def pay(ask):
    """The payment firm stands outside both sites. It gets the lease number with each payment, and refuses one from an old lease."""
    name, ref = who(ask), str(ask.body["ref"])

    def work(db):
        row = db.execute(f"select price, paid, {database.LEASE} from bookings where ref = %s and customer = %s for update", (ref, name)).fetchone()
        if not row:
            raise No(404, "you have no booking with that number")
        if not row[1]:
            call("https://payment-firm.osa.test:8443/payments", "POST", {"ref": ref, "amount": row[0], "lease": row[2]})
            db.execute("update bookings set paid = true where ref = %s", (ref,))
        return row[0]
    return {"ref": ref, "paid": database.writes(work), "by": NAME}


def export(ask):
    """A bulk job: everything, slowly. It's the first to wait when the service is busy."""
    who(ask)
    time.sleep(0.4)
    return {"bookings": database.read(lambda db: db.execute("select count(*) from bookings").fetchone()[0]), "by": NAME}


def state(ask):
    """For the director and for the daily check: is this copy well, which version is it, and what does it reach?"""
    chosen, code = version()
    rows = database.copy(lambda db: db.execute("select count(*) from bookings").fetchone()[0])
    return {"copy": NAME, "version": chosen, "patches": Path("/patches").read_text().strip(), "bookings in this site's own copy": rows, "price of 2 nights": code.price(2), "time": time.time(), "records waiting": len(records.waiting), "settings": hashlib.sha256(json.dumps(settings(), sort_keys=True).encode()).hexdigest()[:16]}


def hosts(ask):
    return dict(sorted(used.items()))


ROUTES = {("POST", "/sign-in"): sign_in, ("POST", "/bookings"): book, ("GET", "/bookings"): bookings, ("POST", "/pay"): pay, ("GET", "/export"): export, ("GET", "/state"): state, ("GET", "/hosts"): hosts}


def answer(ask):
    if ask.program not in settings()["callers"]:
        records.tell("refused a caller", caller=ask.program or ask.person, path=ask.path)
        raise No(403, "this service answers the director, and the programs that check it")
    if (ask.method, ask.path) not in ROUTES:
        raise No(404, "no such page")
    if ask.program == "director":
        time.sleep(settings()["work_ms"] / 1000)   # the time that a real page takes
    return ROUTES[ask.method, ask.path](ask)


print(f"{stamp()} booking service {NAME}, version {version()[0]}, is ready", flush=True)
serve(answer)
