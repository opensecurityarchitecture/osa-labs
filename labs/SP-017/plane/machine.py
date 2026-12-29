"""A computer that does nothing much. It has a file share's port and an administration port open, as computers do, so that a refusal means something."""

import os
import socket
import threading
import time


def talk(wire):
    """Says a word a second, for as long as the other side is there."""
    with wire:
        wire.settimeout(5)
        try:
            while True:
                wire.sendall(b"still here\n")
                time.sleep(0.5)
        except OSError:
            pass


def listen(port):
    # One socket for IPv4 and IPv6
    server = socket.create_server(("", port), family=socket.AF_INET6, dualstack_ipv6=True)
    while True:
        wire, _ = server.accept()
        threading.Thread(target=talk, args=(wire,), daemon=True).start()


if __name__ == "__main__":
    for port in (22, 445, 3389, 5432):
        threading.Thread(target=listen, args=(port,), daemon=True).start()
    print(os.environ["NAME"], "is ready", flush=True)
    threading.Event().wait()
