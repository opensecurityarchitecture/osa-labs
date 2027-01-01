"""The till at the counter. It starts a sale and passes the terminal's sealed message on. It writes down everything it ever sees, to show how little that is."""

import itertools
import json
import threading
import time

from common import No, keep_fresh, note, program_call, serve
from records import send_records

sales, open_ = itertools.count(1), {}


def answer(call):
    if call.person != "paul":
        raise No(403, "the till belongs to the store manager")
    note("/evidence/till.jsonl", saw=json.loads(call.raw or b"{}"))
    if (call.method, call.path) == ("POST", "/sales"):
        sale = f"{time.strftime('%d%H%M%S')}-{next(sales)}"
        open_[sale] = int(call.body["pence"])
        return {"sale": sale, "pence": open_[sale]}
    if (call.method, call.path) == ("POST", "/taps"):
        if open_.get(call.body["sale"]) is None:
            raise No(404, "no such sale")
        return program_call("https://card-payments.osa.test:8443/taps", "POST", call.body)
    raise No(404, "the till starts a sale and passes a card on")


keep_fresh()
threading.Thread(target=send_records, daemon=True).start()
print("the till is ready", flush=True)
serve(answer)
