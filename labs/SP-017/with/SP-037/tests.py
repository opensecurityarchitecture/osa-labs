#!/usr/bin/env python3
"""What only the two labs together can show: SP-037's broker as the one way to an administration port behind SP-017's rules. Run it with: lab test"""

import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1]), str(HERE.parents[3] / "base")]
from results import finish_pair, guarded, record  # noqa: E402
from tests import alerts, at, flows, now, on, run, wait, zones  # noqa: E402  the same probes as in SP-017's own tests

STEP = "Single access route"
TRY = """
import socket, sys
try:
    with socket.create_connection((sys.argv[1], 22), 3) as wire:
        print("open", wire.recv(20).decode().strip())
except ConnectionRefusedError:
    print("refused")
except OSError:
    print("dropped")
"""


def broker(target="ledger.osa.test"):
    return run("docker", "exec", "-i", "osa-sp-037-scan-1", "python", "-B", "-", target, stdin=TRY)   # it shares the broker's address


def one_way():
    began, mine = now(), at("nils", "try", "ledger", "22")
    there = broker()
    record(STEP, "the broker reaches the server's administration port, and an administrator's own computer doesn't", there.startswith("open") and mine.startswith("dropped"), f"{there} {mine}")
    kept = wait(lambda: flows(began, **{"from": "broker", "to": "ledger", "port": 22, "answer": "allowed"}))
    record(STEP, "the records name the broker as the one that connected", kept, kept)
    record(STEP, "a connection through the broker raises no alarm about an administration port", not alerts(began, "Administration port tried from outside the gateway", **{"from": "broker"}), alerts(began, "Administration port tried from outside the gateway"), bool(kept))


def one_server():
    other = broker("ledger-db.osa.test")
    record(STEP, "the broker reaches the servers that a rule names, and no others", other == "dropped", other, on("ledger-db", "true") == "")


def cut():
    try:
        done = zones("omar", "isolate", "apps", "a rehearsal")
        there = broker()
        record(STEP, "a zone that is cut off is closed to the broker as well", there == "dropped", f"{done} {there}")
    finally:
        zones("omar", "release", "apps")
    back = wait(lambda: broker().startswith("open"), 20)
    record(STEP, "after the release the broker reaches it again", back, back)


def main():
    begun = time.time()
    for test in (one_way, one_server, cut):
        guarded(test)
    return finish_pair(HERE, begun)


if __name__ == "__main__":
    sys.exit(main())
