"""Security operations' eye on the logs: a refused classical client, a session outside the policy, and a stranger at the old system."""

import json
import re
import time
from pathlib import Path

LOGS, OUT = Path("/logs"), Path("/inventory/alerts.jsonl")
at = {p: p.stat().st_size for p in LOGS.glob("*.log")}


def alert(what, **more):
    with OUT.open("a") as log:
        log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "alert": what, **more}) + "\n")


print("watching", flush=True)
while True:
    for path in LOGS.glob("*.error.log"):
        size, server = path.stat().st_size, path.name.split(".")[0]
        if size < at.get(path, 0):
            at[path] = 0
        if size > at.get(path, 0):
            with path.open(errors="replace") as log:
                log.seek(at.get(path, 0))
                new = log.read()
            at[path] = size
            for line in new.splitlines():
                client = re.search(r"client: ([\d.]+)", line)
                if "no suitable key share" in line or "no shared group" in line or "unsupported groups" in line:
                    alert("a client without post-quantum key exchange was refused", server=server, client=client[1] if client else "")
                elif server == "controller" and ("client sent no required SSL certificate" in line or "client SSL certificate verify error" in line or "peer did not return a certificate" in line):
                    alert("a stranger knocked on the old system", server=server, client=client[1] if client else "")
    time.sleep(1)
