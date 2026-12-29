#!/usr/bin/env python3
"""try <machine> <port> [6]        one connection, over IPv4 or IPv6: open, refused by the machine, or dropped on the way
try --hold <machine> <port>     keep one open, and say when it stops"""

import json
import socket
import sys
import time


def address(name, six):
    if six:
        return json.load(open("/addresses.json"))["machines"][name if "." in name else f"{name}.osa.test"][1]
    return name if "." in name else f"{name}.osa.test"


hold = sys.argv[1:2] == ["--hold"]
words = sys.argv[2:] if hold else sys.argv[1:]
if len(words) < 2:
    sys.exit(__doc__)
began = time.time()
try:
    wire = socket.create_connection((address(words[0], words[2:] == ["6"]), int(words[1])), 3)
except ConnectionRefusedError:
    sys.exit(f"refused by {words[0]}")
except OSError:
    sys.exit(f"dropped on the way to {words[0]}")
print("open", flush=True)
if hold:
    wire.settimeout(4)
    try:
        while wire.recv(100):
            pass
    except OSError:
        pass
    print(f"stopped after {time.time() - began:.0f} s", flush=True)
