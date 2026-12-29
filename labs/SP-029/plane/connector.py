"""
Stands beside an application and is its only way in. It calls the gateway and waits there for work, so no port of this machine has to be open. It checks the decision
point's signature on each grant itself, since a gateway that somebody took over could send anything. Then it says who the person is, and takes out whatever the browser said about that.
"""

import base64
import http.client
import json
import os
import threading
import time

from common import No, keep_fresh, program_call
from zero import Settings, Tell

ME, GATEWAY = os.environ["ME"], "https://access-gateway.osa.test:8445"
settings, tell = Settings(), Tell(f"/evidence/{ME}.jsonl")
ABOUT = ("x-person", "x-roles", "x-grant", "authorization", "cookie")   # names that speak about the person, or carry their rights


def back(job, status, kind, piece, last):
    return program_call(f"{GATEWAY}/done", "POST", {"job": job["job"], "status": status, "type": kind, "piece": base64.b64encode(piece).decode(), "last": last}).get("go on")


def work(job):
    try:
        said = settings.good(job["grant"], job["app"], job["action"])
        if (job["method"] == "GET") != (job["action"] == "read"):
            raise No(403, "the grant is for another action")
    except No as no:
        tell(event="grant refused", app=job["app"], why=no.why)
        return back(job, 403, "application/json", json.dumps({"why": "the application refused this grant"}).encode(), True)
    head = {k: v for k, v in job["headers"].items() if k.lower() not in ABOUT} | {"X-Person": said["sub"], "X-Grant": job["grant"]}
    line = http.client.HTTPConnection("127.0.0.1", 8080, timeout=20)
    line.request(job["method"], f"/{job['app']}{job['path']}", json.dumps(job["body"]) if job["body"] is not None else None, head)
    got = line.getresponse()
    kind, whole = got.headers.get("Content-Type", "text/plain"), got.headers.get("Content-Length")
    if whole:
        return back(job, got.status, kind, got.read(), True)
    while piece := got.read1(65536):   # an answer that takes a while goes on in pieces, for as long as the gateway wants them
        if not back(job, got.status, kind, piece, False):
            return line.close()
    return back(job, got.status, kind, b"", True)


def one(job):
    try:
        work(job)
    except (OSError, No, http.client.HTTPException) as error:
        print("the application doesn't answer:", type(error).__name__, flush=True)
        back(job, 502, "application/json", b'{"why": "the application doesn\'t answer"}', True)


def wait():
    while True:
        try:
            if job := program_call(f"{GATEWAY}/next", "POST", {}):
                threading.Thread(target=one, args=(job,), daemon=True).start()
        except (OSError, No, KeyError, ValueError, TypeError) as error:
            print("the gateway doesn't answer:", type(error).__name__, str(error)[:120], flush=True)
            time.sleep(2)


if __name__ == "__main__":
    keep_fresh()
    settings.follow()
    for _ in range(2):   # each job runs on a line of its own, so a long download keeps nobody waiting
        threading.Thread(target=wait, daemon=True).start()
    print("connector is ready", flush=True)
    threading.Event().wait()
