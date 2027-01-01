"""What SP-074's programs share beside the common part: the two sites and their databases, who is calling, and records that wait when the log is away."""

import functools
import json
import os
import threading
import time
import urllib.parse
from pathlib import Path

import common
from common import No, keep, load, program_call, stamp

SITES = ("north", "south")
COPIES = ("north-a", "north-b", "south-a", "south-b")
DATABASES = {"north-a": "north", "north-b": "north", "south": "south"}
SITE, COPY = os.environ.get("SITE", ""), os.environ.get("COPY", "")
used = {}   # every host that this program called, and whether the last call got an answer


def call(url, method="GET", body=None, headers=None, timeout=4, pair=common.PAIR):
    """A call from one program to another. It notes whether the host answered."""
    host = urllib.parse.urlsplit(url).hostname
    try:
        text = program_call(url, method, body, headers, raw=True, pair=pair, wait=timeout)
    except No:
        used[host] = True
        raise
    except OSError:
        used[host] = False
        raise
    used[host] = True
    try:
        return json.loads(text or b"{}")
    except ValueError:   # Patroni answers in plain words here and there
        return {"said": text.decode(errors="replace")}


class Call(common.Call):
    """The authority behind the certificate says who asks: a person, or a program of the two sites."""

    def __init__(self, *request):
        super().__init__(*request)
        self.person, self.program = self.name if self.issuer == "lab CA" else None, self.name if self.issuer == "sites CA" else None
        self.client = self.headers.get("X-Client") if self.program == "director" else self.address


serve = functools.partial(common.serve, call=Call, stays=True, wait=30)


class Records:
    """What this program did, for the log outside both sites. While the log is away, the records wait here on disk and nothing stops.

    The log takes a million bytes at once. So a long text is cut, and a batch ends at half of that. A batch that the log refuses would hold up every later record, alerts too."""

    def __init__(self, source, folder="/spool"):
        self.source, self.file, self.lock = source, Path(folder) / "waiting.json", threading.Lock()
        self.waiting = load(self.file, [])
        threading.Thread(target=self.send, daemon=True).start()

    def tell(self, what, **about):
        with self.lock:
            self.waiting.append({"time": stamp(), "source": self.source, "what": what, **{k: v[:500] if isinstance(v, str) else v for k, v in about.items()}})
            keep(self.file, self.waiting)

    def send(self):
        while True:
            time.sleep(0.5)
            batch, size = [], 0
            for one in self.waiting[:200]:
                size += len(json.dumps(one))
                if batch and size > 500_000:
                    break
                batch.append(one)
            if not batch:
                continue
            try:
                call("https://site-log.osa.test:8443/records", "POST", batch)
            except (No, OSError):
                continue
            with self.lock:
                self.waiting = self.waiting[len(batch):]
                keep(self.file, self.waiting)


def order_text(order):
    """What a person signs. Every field that matters is in it, so a signature can't be used for another move."""
    return "|".join(str(order[k]) for k in ("number", "to", "kind", "asked", "why")).encode()


def member(name):
    return f"https://bookings-db-{name}.osa.test:8008"


def cluster(ask=("south", "north-a", "north-b")):
    """The databases as Patroni sees them, from the first node that answers. The lease members decide what every node says."""
    for name in ask:
        try:
            got = call(f"{member(name)}/cluster", timeout=3)
        except (No, OSError):
            continue
        return {m["name"]: m for m in got["members"]}
    return {}


def leader(view):
    return next((n for n, m in view.items() if m["role"] in ("leader", "primary", "master") and m["state"] == "running"), None)
