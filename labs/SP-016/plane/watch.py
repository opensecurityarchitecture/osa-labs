"""Reads the records that came out of the DMZ and the firewalls' own, and raises an alert when a person should look. It says so when a server falls silent."""

import json
import re
import time
from pathlib import Path

RECORDS, FLOWS, ALERTS = Path("/records/records.jsonl"), Path("/flows/records.jsonl"), Path("/evidence/alerts.jsonl")
POLICY = Path("/policy/policy.jsonl")
SERVERS, SILENT = ("front", "mail-in", "web-proxy", "resolver", "mail-out", "name-server"), 20
seen, last_said = {name: time.time() for name in SERVERS}, {}


def alert(what, key="", every=30, **about):
    """The same thing again within half a minute is one alert."""
    if time.time() - last_said.get((what, key), 0) < every:
        return
    last_said[what, key] = time.time()
    with ALERTS.open("a") as file:
        file.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "what": what, **about}) + "\n")


def of_server(record):
    host, text = record.get("host"), str(record.get("log", ""))
    seen[host] = time.time()
    if silent.pop(host, None):
        alert("a server of the DMZ reports again", host, server=host)
    if host == "front" and '"transaction"' in text and (found := re.search(r'"message": ?"([^"]{3,120})"', text)):
        alert("the web application firewall refused a request", found[1], server=host, why=found[1])
    if "REJECT the attachment is a virus" in text or ("reject: body" in text and "virus" in text):
        alert("a virus in a message", server=host)
    if host == "resolver" and "validation failure" in text:
        alert("a name with a bad signature", text[-60:], server=host, line=text[-160:])


def of_flow(record):
    source = record.get("from", "")
    if record.get("answer") == "refused" and source in SERVERS:
        alert("a server of the DMZ tried a connection that no rule names", f"{source}{record.get('to')}{record.get('port')}", server=source, to=record.get("to"), port=record.get("port"), over=record.get("protocol"))


def of_policy(record):
    """The policy manager compares what is live on each firewall with what was approved."""
    if record.get("did") == "compared" and record.get("differs"):
        alert("a firewall's rules changed without an approval", str(record.get("firewall")), firewall=record.get("firewall"), only_live=str(record.get("only_live"))[:200])


class Follow:
    """New lines of a file, from the end of what is there. A line that can't be read is an alert, and the next one is read as usual."""

    def __init__(self, path):
        self.path, self.at = path, path.stat().st_size if path.exists() else 0

    def lines(self):
        if not self.path.exists():
            return
        if self.path.stat().st_size < self.at:
            alert("a file of records got shorter", str(self.path), file=self.path.name)
            self.at = 0
        with self.path.open("rb") as file:
            file.seek(self.at)
            for line in file:
                if not line.endswith(b"\n"):
                    break
                self.at += len(line)
                try:
                    yield json.loads(line)
                except ValueError:
                    alert("a record that can't be read", self.path.name, file=self.path.name)


silent, files = {}, ((Follow(RECORDS), of_server), (Follow(FLOWS), of_flow), (Follow(POLICY), of_policy))
print("dmz-watch is ready", flush=True)
while True:
    time.sleep(1)
    try:
        for file, read in files:
            for record in file.lines():
                if isinstance(record, dict):
                    read(record)
        for name in SERVERS:
            if time.time() - seen[name] > SILENT and name not in silent:
                silent[name] = True
                alert("a server of the DMZ fell silent", name, server=name, seconds=SILENT)
    except Exception as error:   # the watch goes on, whatever one record holds
        print("error:", type(error).__name__, flush=True)
