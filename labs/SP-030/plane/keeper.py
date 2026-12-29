"""
Stands beside the gateway and keeps what it works with: this machine's identity, the contract that the program in the admin zone hands over, and the list of what
security operations took back. Omar's order arrives here, so a token stops counting at the gateway at once, whatever the sign-in service is doing.
"""

import calendar
import json
import re
import threading
import time
from email.utils import formatdate
from pathlib import Path

from common import PAIR, No, keep, keep_fresh, note, serve

KEPT, APPROVED, LOG = Path("/kept"), Path("/state/contract.json"), "/evidence/contract.jsonl"
DENIED, turn = KEPT / "denied.json", threading.Lock()


def put(path, text):
    """In place, and only when it's new, since nginx loads its files again after each change."""
    if not path.exists() or path.read_text() != text:
        new = path.with_suffix(".new")
        new.touch(mode=0o600)
        new.write_text(text)
        new.rename(path)


def day(text):
    return calendar.timegm(time.strptime(text, "%Y-%m-%d"))


def take(contract):
    if not contract["paths"] or not contract["x-api"]["audience"]:
        raise No(400, "that isn't a contract")
    keep(APPROVED, contract)
    more = {}
    if said := contract["x-api"].get("notice"):   # the end was announced, and each answer says so (RFC 9745 and RFC 8594)
        more["ends"] = {"said": day(said), "on": formatdate(day(contract["x-api"]["retires"]), usegmt=True)}
    put(KEPT / "openapi.json", json.dumps({**contract, "x-api": {**contract["x-api"], **more}}))


def identity():
    for kept, own in (("svid-key.pem", PAIR[1]), ("svid.pem", PAIR[0])):
        put(KEPT / kept, Path(own).read_text())


def rounds():
    while True:
        try:
            identity()
        except OSError as error:   # the old one is good for a while yet
            print("error:", type(error).__name__, flush=True)
        with turn:
            keep(DENIED, {**json.loads(DENIED.read_text()), "at": int(time.time())})
        time.sleep(3)


def answer(call):
    if call.path == "/contract":
        if call.program != "api-config":
            raise No(403, f"{call.person or call.program or 'nobody'} doesn't change what this gateway lets through")
        if call.method == "POST":
            take(call.body)
        return json.loads(APPROVED.read_text()) if APPROVED.exists() else {}
    if call.path == "/deny" and call.method == "POST":   # a mark in time. Tokens from before it never count again, and new ones do
        if call.person != "omar":
            raise No(403, f"{call.person or 'a program'} takes nothing back here. Security operations do")
        kind, name = call.body["kind"], call.body["name"]
        if kind not in ("clients", "people") or not re.fullmatch(r"[a-z0-9-]{2,30}", name):
            raise No(400, "that isn't a client or a person")
        with turn:
            held = json.loads(DENIED.read_text())
            held[kind][name] = int(time.time())
            keep(DENIED, held)
        note(LOG, did="took back", kind=kind, name=name, by=call.person)
        return {"tokens issued until now": "refused", "of": name}
    raise No(404, "nothing here answers to that")


if __name__ == "__main__":
    keep_fresh()
    if not DENIED.exists():
        keep(DENIED, {"clients": {}, "people": {}, "at": int(time.time())})
    identity()
    threading.Thread(target=rounds, daemon=True).start()
    print("api is ready", flush=True)
    serve(answer, callers="/lab/trust.pem", port=8444)
