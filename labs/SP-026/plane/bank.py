"""A stand-in for the acquiring bank, on the internet. It knows its merchants by certificates that it issued itself, and keeps the last four digits alone."""

import itertools
import time

from common import No, note, serve, stamp
from cards import card_numbers

numbers, LOG = itertools.count(1), "/log/bank.jsonl"


def answer(call):
    if call.issuer != "bank CA":
        raise No(403, "the bank doesn't know you")
    where, body, reference = (call.method, call.path), call.body, f"B{time.strftime('%H%M%S')}-{next(numbers)}"
    if where == ("POST", "/authorise"):
        good = len(card_numbers(body["number"])) == 1 and body["pence"] > 0 and body["code"] != "999"   # the lab's way to see a refusal
        note(LOG, reference=reference, merchant=call.person, last4=body["number"][-4:], pence=body["pence"], approved=good)
        return {"approved": good, "reference": reference}
    if where == ("POST", "/refund"):
        note(LOG, reference=reference, merchant=call.person, last4=body["number"][-4:], pence=-body["pence"], approved=True)
        return {"reference": reference}
    if where == ("POST", "/emergency"):   # answered by a person at a real bank, day and night
        note(LOG, reference=reference, merchant=call.person, emergency=body["what"])
        return {"case": reference, "answered": stamp(), "says": "Keep the machines as they are, and call your forensic investigator. We block the cards"}
    raise No(404, "no such service")


print("the bank is ready", flush=True)
serve(answer, pair=("/keys/bank.pem", "/keys/bank-key.pem"), callers="/keys/bank-ca.pem")
