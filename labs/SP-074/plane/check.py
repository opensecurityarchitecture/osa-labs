"""One of three checks on three networks outside both sites. It uses the service as a customer does and reports what it saw. It decides nothing."""

import os
import time

from common import No
from sites import call
from helpers import code

ME, secret = os.environ["CHECK"], open("/codes/probe").read().split()
token, until = None, 0
print("the outside check is ready", flush=True)
while True:
    begun, why = time.time(), ""
    try:
        if time.time() > until:
            token = call("https://bookings.osa.test:8443/sign-in", "POST", {"name": "probe", "password": secret[0], "code": code(secret[1], int(time.time() // 30))}, pair=None)["token"]
            until = time.time() + 45
        call("https://bookings.osa.test:8443/bookings", headers={"Authorization": f"Bearer {token}"}, pair=None)
    except (No, OSError) as error:
        why = f"{type(error).__name__} {error}"[:120]
        until = 0 if "401" in why or getattr(error, "code", 0) == 401 else until
    try:
        call("https://failover.osa.test:8444/reports", "POST", {"check": ME, "good": not why, "why": why, "took": round(time.time() - begun, 2)}, timeout=2)
    except (No, OSError):
        pass
    time.sleep(2)
