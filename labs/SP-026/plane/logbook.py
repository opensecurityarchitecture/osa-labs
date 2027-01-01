"""
The card log. The programs of the payment lab send every record here. It refuses a record that holds a card number, writes the rest to a store where nobody
can delete them for twelve months, and raises an alert on the ones that a person should see.
"""

import itertools
import json
import os
import threading
import time
from pathlib import Path

from common import No, keep_fresh, note, serve, stamp
from cards import card_numbers
from bucket import Archive

MAY_SEND = {"checkout", "counter", "card-payments", "vault", "page-watch"}
ALERTS = {
    "card number refused": "high", "too many card numbers asked": "high", "payment page changed": "high", "the payment page can't be read": "high", "unknown card terminal": "high",
    "a terminal's message came twice": "high", "altered amount": "medium", "payment service refused": "medium", "payment from another site": "medium"}
writer = Archive("writer", os.environ["WRITER_KEY"])
waiting, lock, numbers, ONLINE = [], threading.Lock(), itertools.count(1), Path("/evidence/records.jsonl")


def alarm(level, record):
    note("/evidence/alerts.jsonl", level=level, **{k: v for k, v in record.items() if k != "time"})


def answer(call):
    if call.method != "POST" or call.program not in MAY_SEND:
        alarm("high", {"what": "card log refused", "who": call.program or call.person, "address": call.address})
        raise No(403, "the card log takes records from the payment programs")
    if card_numbers(call.raw.decode(errors="replace")):   # the record itself stays out of the alert too
        alarm("high", {"what": "a record held a card number", "sender": call.program})
        raise No(400, "a record may not hold a card number")
    record = {**call.body, "sender": call.program, "came": stamp()}
    with lock:
        waiting.append(record)
        with open(ONLINE, "a") as online:
            online.write(json.dumps(record) + "\n")
    if record["what"] in ALERTS:
        alarm(ALERTS[record["what"]], record)
    return {"kept": True}


def write():
    """One object every two seconds, for as long as there are records."""
    while True:
        time.sleep(2)
        with lock:
            batch = list(waiting)
        if not batch:
            continue
        name = f"{time.strftime('%Y/%m/%d/%H%M%S', time.gmtime())}-{next(numbers)}.jsonl"
        try:
            code = writer.call("PUT", f"/card-log/{name}", body="".join(json.dumps(r) + "\n" for r in batch).encode())[0]
        except OSError:
            code = 0
        if code == 200:
            with lock:
                del waiting[:len(batch)]
        else:
            print("the archive said", code, flush=True)


def watch_archive():
    """The store writes down who asked it for what. A try to delete or to shorten the time is an alert."""
    log, at = Path("/archive-log/messages"), 0
    while True:
        text = log.read_text(errors="replace") if log.exists() else ""
        for line in text[at:].splitlines():
            if any(word in line for word in ("s3_DeleteObject", "s3_PutObjectRetention", "s3_PutObjectLockConfiguration", "s3_DeleteBucket")) and " 403 " in line:
                alarm("high", {"what": "somebody tried to remove a card log record", "line": line[:240]})
        at = len(text)
        time.sleep(2)


keep_fresh()
for job in (write, watch_archive):
    threading.Thread(target=job, daemon=True).start()
print("the card log is ready", flush=True)
serve(answer)
