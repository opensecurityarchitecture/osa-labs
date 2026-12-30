"""Watches the three servers, and opens a case for two things: a program that nobody released, and far more data leaving than usual. Each alert carries a signature, since the cases take no other.

SP-031 has a real monitoring platform. This one is as small as the lab needs."""

import json
import threading
import time
from pathlib import Path

from common import No, note, program_call, sign, stamp, still_connected

SERVERS, USUAL, told = ("dispatch", "quotes", "files"), 1_000_000, set()
released = {s: json.loads(Path(f"/clean/{s}/settings/released.json").read_text()) for s in SERVERS}
threading.Thread(target=still_connected, daemon=True).start()
print("watcher is ready", flush=True)


def alert(server, key, **what):
    if key in told:
        return
    body = json.dumps({"server": server, "seen": stamp(), **what}).encode()
    try:
        got = program_call("https://incident-cases.osa.test:8444/alerts", "POST", body, {"X-Signature": sign(body, "/keys/sign.pem")}, pair=None)
        told.add(key)
        note("/evidence/watcher.jsonl", case=got["case"], server=server, **what)
    except (No, OSError) as no:
        print("the cases don't answer:", no, flush=True)


while True:
    for server in SERVERS:
        try:
            now = program_call(f"https://{server}.osa.test:8443/health", pair=None, wait=3)
        except (No, OSError):
            continue   # a server that is cut off is no news to the people who cut it off
        odd = sorted(set(now["programs"].items()) - set(released[server].items()))
        for name, digest in odd:
            alert(server, (server, name, digest), alert="a program runs that nobody released", program=name, sha256=digest)
        if now["sent in a minute"] > USUAL:
            alert(server, (server, "sends"), alert="a server sends far more than usual", bytes=now["sent in a minute"])
        for key in [k for k in told if k[0] == server]:   # what is over may be told again another time
            if key[1] == "sends" and now["sent in a minute"] == 0 or key[1] != "sends" and (key[1], key[2]) not in odd:
                told.discard(key)
    time.sleep(2)
