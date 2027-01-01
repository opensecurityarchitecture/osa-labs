"""North's front desk: it books straight at North's own copy of the service, as somebody inside that site would, and goes on while the site is cut off."""
import os
import sys
import time

sys.path.insert(0, "/")
from common import No  # noqa: E402
from sites import call  # noqa: E402
from helpers import code  # noqa: E402

DESK = "https://booking-north-a.osa.test:8443"
password, secret = os.environ["PROBE"].split()
until, token = time.time() + 40, None
while time.time() < until:
    try:
        token = token or call(f"{DESK}/sign-in", "POST", {"name": "probe", "password": password, "code": code(secret, int(time.time() // 30))}, {"X-Client": "the front desk"})["token"]
        print("booked", call(f"{DESK}/bookings", "POST", {"nights": 1, "note": "at North's front desk"}, {"X-Client": "the front desk", "Authorization": "Bearer " + token}, timeout=6)["ref"], flush=True)
    except (No, OSError):
        pass   # no confirmation, so this one doesn't count
    time.sleep(0.2)
