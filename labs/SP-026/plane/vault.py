"""
The token vault: the one place that keeps a card number. The key service encrypts each number, and the database holds the result beside a token that
says nothing about the card. A program that isn't on the list gets no number back, and one that is on it gets a few a minute.
"""

import base64
import json
import secrets
import ssl
import threading
import time
from pathlib import Path

import pg8000.native
from common import No, keep_fresh, serve
from records import Keys, send_records, tell
from cards import luhn

CALLERS, keys, lock, link, asked = json.loads(Path("/callers.json").read_text()), Keys("cards"), threading.Lock(), {"until": 0, "db": None}, {}


def db(sql, **values):
    """The database account lasts five minutes, so a new one is fetched before that."""
    with lock:
        for last in (False, True):
            if time.time() > link["until"]:
                account = keys("database/creds/card-vault")["data"]
                link["db"] = pg8000.native.Connection(account["username"], host="vault-db.osa.test", database="vault", password=account["password"], ssl_context=ssl.create_default_context(cafile="/lab/ca.pem"))
                link["until"] = time.time() + 200
            try:
                return link["db"].run(sql, **values) or []
            except (pg8000.exceptions.InterfaceError, OSError):
                link["until"] = 0
                if last:
                    raise OSError("the vault's database doesn't answer") from None


def b64(text):
    return base64.b64encode(text.encode()).decode()


def limited(caller):
    """How often this caller had a number in the last minute."""
    now = time.time()
    asked[caller] = [t for t in asked.get(caller, []) if t > now - 60]
    if len(asked[caller]) >= CALLERS[caller]["numbers a minute"]:
        tell("too many card numbers asked", who=caller, limit=CALLERS[caller]["numbers a minute"])
        raise No(429, "that is more card numbers a minute than this caller needs")
    asked[caller].append(now)


def answer(call):
    who = call.program or call.person
    if who not in CALLERS:
        tell("card number refused", who=who, address=call.address, asked=call.path[:40])
        raise No(403, "the vault answers the programs on its list, and you aren't on it")
    if (call.method, call.path) == ("POST", "/cards"):
        number, token = call.body["number"], f"tok_{secrets.token_hex(16)}"
        if not number.isdecimal() or not luhn(number):
            raise No(400, "that isn't a card number")
        sealed = keys("transit/encrypt/card-numbers", {"plaintext": b64(number), "associated_data": b64(token)})["data"]["ciphertext"]   # bound to its token, so nobody can swap two rows
        db("INSERT INTO card (token, sealed, last4, keep_until) VALUES (:token, :sealed, :last4, now() + make_interval(secs => :seconds))", token=token, sealed=sealed, last4=number[-4:], seconds=float(call.body["keep seconds"]))
        return {"token": token, "last4": number[-4:]}
    if (call.method, call.path) == ("POST", "/numbers"):
        limited(who)
        row = db("SELECT sealed FROM card WHERE token = :token", token=call.body["token"])
        if not row:
            raise No(404, "no such token")
        tell("card number read", who=who, token=call.body["token"], why=str(call.body["why"])[:80])
        return {"number": base64.b64decode(keys("transit/decrypt/card-numbers", {"ciphertext": row[0][0], "associated_data": b64(call.body["token"])})["data"]["plaintext"]).decode()}
    if (call.method, call.path) == ("GET", "/count"):
        return {"cards": db("SELECT count(*) FROM card")[0][0]}
    raise No(404, "the vault keeps cards, gives numbers back and counts them")


def clear():
    """The retention schedule: a number past its date is gone within ten seconds."""
    while True:
        try:
            gone = db("DELETE FROM card WHERE keep_until < now() RETURNING token")
            if gone:
                tell("cards past their date deleted", many=len(gone))
        except (OSError, No, pg8000.exceptions.DatabaseError) as error:
            print("clearing:", type(error).__name__, flush=True)
        time.sleep(10)


keep_fresh()
db("SELECT 1")
for job in (clear, send_records):
    threading.Thread(target=job, daemon=True).start()
print("the vault is ready", flush=True)
serve(answer)
