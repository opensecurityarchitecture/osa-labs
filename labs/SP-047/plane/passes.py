"""The tokens that the session manager signs: what one says, and the signature under it."""

import base64
import json
import time

from common import No, sign, signed


def make_pass(key, **says):
    body = base64.urlsafe_b64encode(json.dumps(says).encode()).decode()
    return f"{body}.{sign(body.encode(), key)}"


def read_pass(text, key):
    """What a pass says, once its signature and its end are checked. Without a good one the call ends here."""
    body, _, signature = (text or "").removeprefix("Bearer ").partition(".")
    if not body or not signed(body.encode(), signature, key):
        raise No(401, "that isn't a token of the session manager")
    says = json.loads(base64.urlsafe_b64decode(body))
    if says["ends"] < time.time():
        raise No(401, "this token has ended")
    return says
