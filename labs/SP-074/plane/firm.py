"""The payment firm, outside both sites. It remembers the highest lease number it has seen and refuses a payment with a lower one, so a site that lost its lease can't charge anybody."""

import threading
from pathlib import Path

from common import No, keep, load, note
from sites import serve

STATE, lock = Path("/state/firm.json"), threading.Lock()


def answer(ask):
    if not (ask.program or "").startswith("booking-") or ask.path != "/payments":
        raise No(403, "for the booking service only")
    with lock:
        state, lease = load(STATE, {"highest lease": 0, "paid": {}}), int(ask.body["lease"])
        if lease < state["highest lease"]:
            note("/state/payments.jsonl", what="refused", ref=ask.body["ref"], lease=lease, highest=state["highest lease"], caller=ask.program)
            raise No(409, f"lease {lease} is over: {state['highest lease']} is the highest one so far")
        state["highest lease"] = lease
        if ask.body["ref"] not in state["paid"]:
            state["paid"][ask.body["ref"]] = ask.body["amount"]
            note("/state/payments.jsonl", what="paid", ref=ask.body["ref"], amount=ask.body["amount"], lease=lease, caller=ask.program)
        keep(STATE, state)
    return {"paid": ask.body["amount"]}


print("the payment firm is ready", flush=True)
serve(answer)
