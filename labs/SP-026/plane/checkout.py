"""
The payment page, on a machine of its own. It shows an order's amount and passes the card on. The page may run the scripts of the inventory and no others:
their digests go into the policy that the browser enforces, so a changed or an added script doesn't run.
"""

import html
import json
import re
import threading
from pathlib import Path

from common import No, keep_fresh, program_call, serve
from records import send_records, tell

PAGE, INVENTORY = Path("/page"), json.loads(Path("/inventory.json").read_text())
PAYMENTS = "https://card-payments.osa.test:8443"
ALLOWED = " ".join(f"'sha384-{s['sha384']}'" for s in INVENTORY.values())
HEADERS = {
    "Content-Security-Policy": f"default-src 'none'; script-src {ALLOWED}; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}


def page(name, code=200, **words):
    text = (PAGE / name).read_text()
    for key, value in words.items():
        text = text.replace("{" + key + "}", html.escape(str(value)))
    return code, text, {**HEADERS, "Content-Type": "text/html; charset=utf-8"}


def answer(call):
    if call.method == "GET" and call.path in ("/pay.js", "/pay.css"):
        return 200, (PAGE / call.path[1:]).read_text(), {**HEADERS, "Content-Type": "text/javascript" if call.path == "/pay.js" else "text/css"}
    if call.method == "GET" and (wanted := re.fullmatch(r"/pay/(\d{1,9})", call.path)):
        costs = program_call(f"{PAYMENTS}/orders/{wanted[1]}")["pence"] if int(wanted[1]) else 0   # order 0 is an example, which the page watch reads
        return page("pay.html", order=wanted[1], pence=costs, amount=f"{costs / 100:.2f}")
    if (call.method, call.path) == ("POST", "/pay") and call.form:
        if (origin := call.headers.get("Origin")) not in (None, "https://checkout.osa.test:8443"):
            tell("payment from another site", origin=str(origin)[:60], address=call.address)
            raise No(403, "a payment starts on this page")
        try:
            done = program_call(f"{PAYMENTS}/payments", "POST", {k: call.body.get(k, "") for k in ("order", "pence", "number", "expiry", "code")})
        except No as no:
            return page("said.html", no.code, title="No payment was made", words=no.why or "Try again in a minute")
        return page("said.html", 200 if done["approved"] else 402, title="Paid" if done["approved"] else "The bank said no", words=f"{done['payment']}: {done['pence'] / 100:.2f} with the card that ends in {done['last4']}")
    raise No(404, "no such page")


keep_fresh()
threading.Thread(target=send_records, daemon=True).start()
print("the payment page is ready", flush=True)
serve(answer, pair=("/keys/checkout.pem", "/keys/checkout-key.pem"), known=False, forms=True)   # a page for customers asks for no certificate
