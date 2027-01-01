"""The gate of the clean room. It sits on the firewall, with rules of its own: nobody reaches a rebuilt server, and none reaches out, until its service is released. The vault alone may come in, to the pipeline."""

import os
import subprocess
import threading
import time
from pathlib import Path

from common import No, keep, load
from recovery import serve

NET, STATE = os.environ["LAB_NET"], Path("/state/open.json")
VAULT, ROOM = f"{NET}.90.50", f"{NET}.170"
SERVERS = {"sign-in": [f"{ROOM}.21"], "leave": [f"{ROOM}.30"], "expenses": [f"{ROOM}.31"]}
turn = threading.RLock()


def rules(service):
    released = [a for s in service for a in SERVERS[s]]
    return f"""table inet clean
delete table inet clean
table inet clean {{
 set released {{ type ipv4_addr; {f"elements = {{ {', '.join(released)} }}" if released else ""} }}
 chain forward {{
  type filter hook forward priority -10; policy accept;
  ip daddr {ROOM}.0/24 ip saddr != {VAULT} ip daddr != @released counter drop comment "into the clean room"
  ip saddr {ROOM}.0/24 ip daddr != {VAULT} ip saddr != @released counter drop comment "out of the clean room"
 }}
}}
"""


def load_rules():
    got = subprocess.run(["nft", "-f", "-"], input=rules(load(STATE, [])), capture_output=True, text=True)
    if got.returncode:
        raise OSError(got.stderr.strip()[:200])


def stay():
    """The room is closed from the first moment, and again within seconds if somebody takes the rules away."""
    while True:
        with turn:
            if subprocess.run(["nft", "list", "table", "inet", "clean"], capture_output=True).returncode:
                load_rules()
        if set(os.listdir("/sys/class/net")) <= {"lo"}:   # the firewall started again, and this program is left with a network that leads nowhere
            os._exit(1)
        time.sleep(2)


def answer(ask):
    if ask.program != "rebuild":
        raise No(403, "the gate takes orders from the clean room's pipeline alone")
    with turn:
        now = load(STATE, [])
        if ask.path == "/open":
            now = [*dict.fromkeys([*now, ask.body["service"]])]
            _ = SERVERS[ask.body["service"]]
        elif ask.path == "/close-all":
            now = []
        keep(STATE, now)
        load_rules()
    return {"open": now}


load_rules()
threading.Thread(target=stay, daemon=True).start()
print("the clean room is closed", flush=True)
serve(answer, port=8447)
