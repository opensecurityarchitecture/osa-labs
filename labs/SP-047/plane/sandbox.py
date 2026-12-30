"""One sandbox for one task. This part waits for the session manager, hands the task to the agent and ends with it. Docker then starts an empty one.

The agent runs under another number than this part does. So it can't read the key that this part shows to the session manager, and it can't stop the clock that ends it.
"""

import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time

from common import PAIR, still_connected

AGENT, BEGUN = 20001, time.time()


def wait_for_a_task():
    """It listens until the session manager has brought one task, and closes the door behind it."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="/lab/trust.pem")
    context.load_cert_chain(*PAIR)
    context.verify_mode = ssl.CERT_REQUIRED
    with socket.create_server(("", 8443), family=socket.AF_INET6, dualstack_ipv6=True) as door:
        while True:
            wire, _ = door.accept()
            wire.settimeout(5)
            try:
                with context.wrap_socket(wire, server_side=True) as line:
                    name = next(v for part in line.getpeercert()["subject"] for k, v in part if k == "commonName")
                    text = b""
                    while b"\r\n\r\n" not in text:
                        text += line.recv(65536) or b"\r\n\r\n"
                    head, _, body = text.partition(b"\r\n\r\n")
                    size = next((int(h.split(b":")[1]) for h in head.split(b"\r\n") if h.lower().startswith(b"content-length:")), 0)
                    while len(body) < size:
                        body += line.recv(65536) or b"\0" * size
                    good = name == "sessions.osa.test"
                    line.sendall(b"HTTP/1.1 %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}" % (b"200 OK" if good else b"403 Forbidden"))
                    if good:
                        return json.loads(body)
            except (OSError, ValueError, StopIteration):
                continue


threading.Thread(target=still_connected, daemon=True).start()
print("a sandbox is ready", flush=True)
task = wait_for_a_task()
agent = subprocess.Popen([sys.executable, "-B", "/agent.py"], stdin=subprocess.PIPE, text=True, user=AGENT, group=AGENT, extra_groups=[], start_new_session=True, env={"PATH": os.environ["PATH"], "HOME": "/tmp"}, cwd="/tmp")
try:
    agent.communicate(json.dumps(task), timeout=max(1, task["ends"] - time.time()))
except subprocess.TimeoutExpired:
    print("its time is over", flush=True)
try:
    os.killpg(agent.pid, signal.SIGKILL)
except ProcessLookupError:
    pass
time.sleep(max(0, 10.5 - (time.time() - BEGUN)))   # Docker waits longer and longer before it starts a container again that ended within ten seconds
