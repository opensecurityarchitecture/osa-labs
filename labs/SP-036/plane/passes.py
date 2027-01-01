"""The passes of the response team's sign-in and of the company's: what one says, and the sign-in's signature under it."""

import base64
import json
import time

from common import No, sign, signed

HOUR = 10   # an hour of the law lasts ten seconds here


def make_pass(key, **says):
    body = base64.urlsafe_b64encode(json.dumps(says).encode()).decode()
    return f"{body}.{sign(body.encode(), key)}"


def read_pass(text, key):
    """What a pass says, once its signature and its end are checked. Without a good one the call ends here."""
    body, _, signature = (text or "").removeprefix("Bearer ").partition(".")
    if not body or not signed(body.encode(), signature, key):
        raise No(401, "that isn't a pass of this sign-in")
    says = json.loads(base64.urlsafe_b64decode(body))
    if says["ends"] < time.time():
        raise No(401, "this pass has ended")
    return says
