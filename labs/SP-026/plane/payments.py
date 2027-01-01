"""
The payment service. It takes a card from the payment page or, sealed, from a card terminal, and asks the bank. The amount of an order comes from the shop
itself. After the bank's answer the security code is gone, the vault has the number, and everything else has a token.
"""

import base64
import json
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, program_call, serve, stamp
from records import Keys, send_records, tell
from cards import luhn

SHOP, VAULT, BANK = "https://shopfront.osa.test:8444/orders/", "https://vault.osa.test:8443", "https://bank.osa.test:8443"
STORE, COUNTS, TERMINALS = Path("/state/payments.json"), Path("/state/counts.json"), Path("/list/terminals.json")
keys, lock = Keys("cards"), threading.Lock()
paid, counts = (json.loads(file.read_text()) if file.exists() else empty for file, empty in ((STORE, []), (COUNTS, {})))
KEEP = 180 * 24 * 3600   # seconds a number stays, for refunds


def bank(path, body):
    """The bank's own certificate authority signed both ends of this connection."""
    return program_call(BANK + path, "POST", body, pair=("/keys/merchant.pem", "/keys/merchant-key.pem"), trust="/keys/bank-ca.pem")


def checked(number, expiry, code):
    if not (isinstance(number, str) and number.isascii() and number.isdecimal() and 13 <= len(number) <= 19 and luhn(number)):
        raise No(400, "that isn't a card number")
    if not re.fullmatch(r"(0[1-9]|1[0-2])/\d\d", expiry or "") or (expiry[3:], expiry[:2]) < tuple(time.strftime("%y %m").split()):
        raise No(400, "that card is past its date")
    if code is not None and not re.fullmatch(r"\d{3,4}", code):
        raise No(400, "that isn't a security code")


def take(what, pence, number, expiry, code, days=KEEP):
    """Asks the bank, and keeps what may be kept."""
    checked(number, expiry, code)
    with lock:
        if any(p["for"] == what and p["approved"] and not p["refunded"] for p in paid):
            raise No(409, f"{what} is paid already")
        said = bank("/authorise", {"number": number, "expiry": expiry, "code": code, "pence": pence})
        del code   # nothing below may use it
        token = program_call(f"{VAULT}/cards", "POST", {"number": number, "keep seconds": days})["token"] if said["approved"] else None
        paid.append({"payment": f"PAY-{len(paid) + 1}", "at": stamp(), "for": what, "pence": pence, "last4": number[-4:], "token": token, "approved": said["approved"], "bank": said["reference"], "refunded": None})
        keep(STORE, paid)
    tell("payment", **{k: paid[-1][k] for k in ("payment", "for", "pence", "approved", "bank")})
    return {k: paid[-1][k] for k in ("payment", "for", "pence", "last4", "approved")}


def signed_by(terminal, body):
    """The terminal signs what its screen shows, with a key that never leaves it."""
    told = json.dumps([body[k] for k in ("serial", "sale", "pence", "count", "sealed")]).encode()
    with tempfile.NamedTemporaryFile() as public, tempfile.NamedTemporaryFile() as signature:
        public.write(terminal["key"].encode()), signature.write(base64.b64decode(body["signature"])), public.flush(), signature.flush()
        return subprocess.run(["openssl", "dgst", "-sha384", "-verify", public.name, "-signature", signature.name], input=told, capture_output=True).returncode == 0


def tapped(body):
    """A sealed message from a terminal. The till that passes it on can't read or change it."""
    terminal = json.loads(TERMINALS.read_text()).get(body["serial"])
    if not terminal or not signed_by(terminal, body):
        tell("unknown card terminal", serial=str(body["serial"])[:20])
        raise No(403, "that terminal isn't on the register, or somebody changed its message")
    with lock:   # kept on disk, so a restart doesn't let an old message in
        if body["count"] <= counts.get(body["serial"], 0):
            tell("a terminal's message came twice", serial=body["serial"])
            raise No(409, "this message was here before")
        counts[body["serial"]] = body["count"]
        keep(COUNTS, counts)
    card = json.loads(base64.b64decode(keys("transit/decrypt/terminals", {"ciphertext": f"vault:v1:{body['sealed']}"})["data"]["plaintext"]))
    return take(f"sale {body['sale']}", int(body["pence"]), card["number"], card["expiry"], None)


def order(number):
    """The shop says what an order costs. The customer's browser doesn't."""
    if not re.fullmatch(r"\d{1,9}", str(number)):
        raise No(400, "that isn't an order number")
    return program_call(f"{SHOP}{number}")


def answer(call):
    where = (call.method, call.path)
    if call.program == "checkout" and call.method == "GET" and call.path.startswith("/orders/"):
        return order(call.path.removeprefix("/orders/"))
    if call.program == "checkout" and where == ("POST", "/payments"):
        costs = order(call.body["order"])["pence"]
        if int(call.body["pence"]) != costs:
            tell("altered amount", order=str(call.body["order"])[:12], shown=str(call.body["pence"])[:12], costs=costs)
            raise No(409, "the amount isn't the order's")
        return take(f"order {call.body['order']}", costs, call.body.get("number"), call.body.get("expiry"), call.body.get("code") or "")
    if call.program == "counter" and where == ("POST", "/taps"):
        return tapped(call.body)
    if call.person == "ines" and where == ("GET", "/payments"):
        return paid[-50:]
    if call.person == "ines" and where == ("POST", "/refunds"):
        with lock:
            one = next((p for p in paid if p["payment"] == call.body["payment"] and p["approved"] and not p["refunded"]), None)
            if not one:
                raise No(404, "no such payment, or it was refunded")
            number = program_call(f"{VAULT}/numbers", "POST", {"token": one["token"], "why": f"refund of {one['payment']}"})["number"]
            one["refunded"] = bank("/refund", {"number": number, "pence": one["pence"]})["reference"]
            keep(STORE, paid)
        tell("refund", payment=one["payment"], who=call.person)
        return one
    if call.person == "ines" and where == ("POST", "/breach"):
        return bank("/emergency", {"what": str(call.body["what"])[:200]})
    tell("payment service refused", who=call.program or call.person, address=call.address, asked=call.path[:40])
    raise No(403, "not for you")


keep_fresh()
threading.Thread(target=send_records, daemon=True).start()
print("the payment service is ready", flush=True)
serve(answer)
