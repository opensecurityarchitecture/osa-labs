"""Watches the monitoring itself, from outside it. A test event goes in where every record goes in, and has to come out as a finding in the queue.

When none has come out for a while, Mei's phone rings, by a route that uses no part of the platform.
"""

import os
import threading
import time

from common import No, keep_fresh, note, program_call, stamp
from monitoring import tell

EVERY, LIMIT = int(os.environ["EVERY"]), int(os.environ["LIMIT"])


def send():
    number = 0
    while True:
        number += 1
        try:
            tell("platform-test", f"test event {number}", program="platform-watch")
        except (OSError, No) as error:
            print("the test event didn't get in:", str(error)[:120], flush=True)
        time.sleep(EVERY)


keep_fresh()
threading.Thread(target=send, daemon=True).start()
print("platform-watch is ready", flush=True)
last, ringing = time.time(), False
while True:
    try:
        last = max(last, time.time() - program_call("https://console.osa.test:8443/last-test")["seconds"])
    except (OSError, No):
        pass   # no answer is no sign of life
    if time.time() - last > LIMIT and not ringing:
        text = f"the monitoring platform has shown no test event for {round(time.time() - last)} seconds"
        with open("/phones/mei/messages", "a") as phone:
            phone.write(f"{stamp()} {text}\n")
        note("/evidence/platform.jsonl", ringing=True, text=text)
        ringing = True
    elif ringing and time.time() - last < EVERY * 3:
        note("/evidence/platform.jsonl", ringing=False, text="test events come out again")
        ringing = False
    time.sleep(3)
