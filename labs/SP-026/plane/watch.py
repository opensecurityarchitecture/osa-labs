"""Reads the payment page every ten seconds the way a customer's browser gets it, and compares each script and the policy with the inventory. A difference is an alert."""

import base64
import hashlib
import json
import re
import ssl
import time
import threading
import urllib.request
from pathlib import Path

from common import keep_fresh, note
from records import send_records, tell

SITE, INVENTORY = "https://checkout.osa.test:8443", {s["sha384"]: name for name, s in json.loads(Path("/inventory.json").read_text()).items()}
EVERY, STATE = 10, "/evidence/page-watch.jsonl"


def get(path):
    with urllib.request.urlopen(SITE + path, context=ssl.create_default_context(cafile="/lab/ca.pem"), timeout=10) as got:
        return got.read().decode(), got.headers


def digest(text):
    return base64.b64encode(hashlib.sha384(text.encode()).digest()).decode()


def differences():
    """What a reader of the page would get that nobody approved."""
    text, headers = get("/pay/0")
    found = []
    for tag, inside in re.findall(r"<script\b([^>]*)>(.*?)</script", text, re.S | re.I):
        source = re.search(r"""src=["']?([^"'\s>]+)""", tag)
        if source and not source[1].startswith("/"):
            found.append(f"a script from {source[1][:60]}")
        elif digest(get(source[1])[0] if source else inside) not in INVENTORY:
            found.append(f"a script that isn't on the inventory: {source[1] if source else inside.strip()[:60]}")
    if re.search(r"<[^>]+\son\w+\s*=", text):
        found.append("a script inside a tag")
    allowed = set(re.findall(r"'sha384-([^']+)'", headers.get("Content-Security-Policy", "")))
    if allowed != set(INVENTORY) or "unsafe" in headers.get("Content-Security-Policy", "unsafe"):
        found.append("another policy than the inventory gives")
    return found


keep_fresh()
threading.Thread(target=send_records, daemon=True).start()
print("the page watch is ready", flush=True)
last, silent = [], 0
while True:
    try:
        now, silent = differences(), 0
    except (OSError, ValueError) as error:
        now, silent = last, silent + 1
        if silent == 3:   # a watch that sees nothing says so
            tell("the payment page can't be read", why=type(error).__name__)
    if now != last:
        tell("payment page changed" if now else "payment page as approved again", found=now)
        note(STATE, found=now)
    last = now
    time.sleep(EVERY)
