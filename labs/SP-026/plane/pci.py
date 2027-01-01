#!/usr/bin/env python3
"""The command at the desks of the payment lab. What works depends on who you are.

  pci pay 12 [NUMBER] [--code 123] [--expiry 12/29] [--pence 1]    Lea: pays for an order of the shop, as a browser would
  pci tap 480 [NUMBER] [--serial T-9999]                           Paul: a sale at the counter. The card terminal seals the number
  pci payments | refund PAY-1                                      Ines: the payments, with a token in place of each card number
  pci breach "card numbers may be out"                             Ines: calls the bank's emergency number, and times the call
  pci alerts                                                       Omar: the last alerts of the card log
  pci alerts --wait "WORDS" [SECONDS] [SINCE]                      Omar: waits for a new alert with those words, and fails without one
  pci log find TEXT [--month 2026/01]                              Omar: a search in the twelve months of records
"""

import base64
import hashlib
import html
import json
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from common import No, program_call

ME, TEST = ("/me.pem", "/me-key.pem"), "4111111111111111"
PAGE, PAYMENTS, TILL = "https://checkout.osa.test:8443", "https://card-payments.osa.test:8443", "https://counter.osa.test:8443"


def option(name, usual):
    if name in sys.argv:
        at = sys.argv.index(name)
        value = sys.argv[at + 1]
        del sys.argv[at:at + 2]
        return value
    return usual


def wait_for(read, words, seconds="120", since=""):
    """The first alert with those words from that time on, or else from now on."""
    since, until = since or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() + int(seconds)
    while time.time() < until:
        for found in read():
            if found.get("queued", found["time"]) >= since and words.lower() in json.dumps(found, ensure_ascii=False).lower():
                return found
        time.sleep(1)
    sys.exit(f"no alert with those words in {seconds} seconds")


def get(path, form=None):
    request = urllib.request.Request(PAGE + path, data=urllib.parse.urlencode(form).encode() if form else None, headers={"Origin": PAGE} if form else {})
    try:
        with urllib.request.urlopen(request, context=ssl.create_default_context(cafile="/lab/ca.pem"), timeout=30) as got:
            return got.read().decode(), got.headers
    except urllib.error.HTTPError as error:
        return error.read().decode(errors="replace"), error.headers


def pay(order, number=TEST):
    """What a browser does with the page: it reads the policy, runs the scripts that the policy names, and sends the form."""
    code, expiry, pence = option("--code", "123"), option("--expiry", time.strftime("12/%y")), option("--pence", None)
    text, headers = get(f"/pay/{order}")
    ran, refused = [], []
    for tag, inside in re.findall(r"<script\b([^>]*)>(.*?)</script", text, re.S | re.I):
        source = re.search(r'src="([^"]+)"', tag)
        digest = base64.b64encode(hashlib.sha384((get(source[1])[0] if source else inside).encode()).digest()).decode()
        (ran if f"'sha384-{digest}'" in headers.get("Content-Security-Policy", "") else refused).append(source[1] if source else inside.strip()[:60])
    asked = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', text))
    if not asked:
        sys.exit(said(text))
    text, _ = get("/pay", {**asked, **({"pence": pence} if pence else {}), "number": number, "expiry": expiry, "code": code})
    return {"scripts that ran": ran, "scripts the browser refused": refused, "answer": said(text)}


def said(text):
    return html.unescape(" ".join(re.findall(r"<(?:h1|p)>(.*?)</(?:h1|p)>", text)) or text[:200])


def openssl(*words, data):
    return subprocess.run(["openssl", *words], input=data, capture_output=True, check=True).stdout


def tap(pence, number=TEST):
    """The till starts the sale. The terminal seals the card with a public key, and signs what its screen showed with a key of its own."""
    serial = option("--serial", "T-1001")
    device = Path("/device") / serial
    if not device.exists():   # a terminal that somebody brought along
        device = Path("/tmp")
        openssl("ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "/tmp/key.pem", data=b"")
    sale = program_call(f"{TILL}/sales", "POST", {"pence": int(pence)}, pair=ME)["sale"]
    card = json.dumps({"number": number, "expiry": time.strftime("12/%y")}).encode()
    sealed = base64.b64encode(openssl("pkeyutl", "-encrypt", "-pubin", "-inkey", "/acquirer.pem", "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", data=card)).decode()
    message = {"serial": serial, "sale": sale, "pence": int(pence), "count": time.time_ns() // 1_000_000, "sealed": sealed}
    message["signature"] = base64.b64encode(openssl("dgst", "-sha384", "-sign", str(device / "key.pem"), data=json.dumps([message[k] for k in ("serial", "sale", "pence", "count", "sealed")]).encode())).decode()
    return program_call(f"{TILL}/taps", "POST", message, pair=ME)


def find(words):
    from bucket import Archive
    month, archive = option("--month", ""), Archive("reader", Path("/reader.key").read_text().strip())
    words = sys.argv[3:]
    names, after = [], ""
    while page := [n for n in re.findall(r"<Key>([^<]+)</Key>", archive.call("GET", "/card-log", {"list-type": "2", "prefix": month, "start-after": after})[1].decode())]:
        names, after = names + page, page[-1]
    lines = (json.loads(line) | {"in": name} for name in names for line in archive.call("GET", f"/card-log/{name}")[1].decode().splitlines())
    return [line for line in lines if " ".join(words) in json.dumps(line)][-20:]


def main():
    what, words = (sys.argv[1:2] or ["help"])[0], sys.argv[2:]
    if what in ("pay", "tap") and words:
        plain = [w for i, w in enumerate(words) if not w.startswith("--") and not (i and words[i - 1].startswith("--"))]
        return (pay if what == "pay" else tap)(*plain)
    if what == "payments":
        return program_call(f"{PAYMENTS}/payments", pair=ME)
    if what == "refund" and words:
        return program_call(f"{PAYMENTS}/refunds", "POST", {"payment": words[0]}, pair=ME)
    if what == "breach" and words:
        begun = time.time()
        return {**program_call(f"{PAYMENTS}/breach", "POST", {"what": " ".join(words)}, pair=ME), "seconds": round(time.time() - begun, 2)}
    if what == "alerts":
        file = Path("/evidence/alerts.jsonl")
        if words[:1] == ["--wait"] and len(words) > 1:
            return wait_for(lambda: [json.loads(line) for line in file.read_text().splitlines()[-30:]] if file.exists() else [], *words[1:])
        return [json.loads(line) for line in file.read_text().splitlines()[-30:]] if file.exists() else []
    if what == "log" and words[:1] == ["find"] and len(words) > 1:
        return find(words[1:])
    if what == "help":
        print(__doc__.strip())
        sys.exit(0)
    sys.exit(__doc__)


if __name__ == "__main__":
    try:
        print(json.dumps(main(), indent=1))
    except No as no:
        sys.exit(f"refused: {no.why}")
    except OSError as error:
        sys.exit(f"no answer: {error}")
