"""Reads each finding of the detection engine, adds what an analyst would look up, puts it in the queue, and orders what the signed list allows."""

import base64
import json
import os
import re
import ssl
import time
import urllib.request
from pathlib import Path

from common import No, keep, keep_fresh, program_call

INVENTORY, RIGHTS, SEEN = json.loads(Path("/inventory.json").read_text()), json.loads(Path("/rights.json").read_text()), Path("/state/seen.json")
AUTH = "Basic " + base64.b64encode(os.environ["INDEXER_USER"].encode()).decode()
TLS = ssl.create_default_context(cafile="/lab/indexer-ca.pem")
CONSOLE, CASES, ISOLATION = "https://console.osa.test:8443", "https://cases.osa.test:8443", "https://isolation.osa.test:8443"


def findings(since):
    """Two hours back each time. After a failure an old record can turn into a finding later than a new one."""
    body = {"size": 1000, "sort": [{"@timestamp": "asc"}], "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": since}}}, {"range": {"@timestamp": {"gte": "now-2h"}}}]}}}
    ask = urllib.request.Request("https://wazuh.indexer:9200/wazuh-findings-v5-*/_search?ignore_unavailable=true", json.dumps(body).encode(), {"Authorization": AUTH, "Content-Type": "application/json"})
    with urllib.request.urlopen(ask, context=TLS, timeout=20) as got:
        return json.load(got)["hits"]["hits"]


def enriched(found):
    """Everything that an analyst would look up first."""
    rule, machine, text = found["wazuh"]["rule"], found.get("host", {}).get("hostname", "unknown"), found.get("message", "")
    about = INVENTORY.get(machine, {})
    accounts = {name: RIGHTS[name] for name in RIGHTS if re.search(rf"\b{name}\b", text)}
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    planned = [c for c in program_call(f"{CASES}/changes") if c["machine"] == machine and c["from"] <= now <= c["until"] and c["who"] in accounts]
    linked = [a["id"] for a in program_call(f"{CONSOLE}/alerts") if a["machine"] == machine and a["machine"] != "monitoring"]
    return {"title": rule["title"], "level": rule.get("level", "medium"), "machine": machine, "message": text, "time": found["@timestamp"], "owner": about.get("owner"), "vital": about.get("vital"),
            "kind": about.get("kind"), "open flaws": about.get("flaws", []), "accounts": accounts, "linked": linked[-5:], "planned": planned[0]["id"] if planned else None}


def respond(alert):
    """The signed list says which finding may do what without a person."""
    done = []
    orders = [] if alert["planned"] else program_call(f"{ISOLATION}/allowed")["findings"].get(alert["title"], [])
    for order in orders:
        try:
            done.append({"order": order, "answer": program_call(f"{ISOLATION}/{order}", "POST", {"machine": alert["machine"], "why": alert["title"]})})
        except No as no:
            done.append({"order": order, "answer": f"refused: {no.why}"})
    return done


def work(state):
    for hit in findings(state["since"]):
        found = hit["_source"]
        if hit["_id"] in state["ids"]:
            continue
        alert = enriched(found)
        alert["actions"] = [] if alert["title"] == "Test event" else respond(alert)
        program_call(f"{CONSOLE}/alerts", "POST", alert)
        state["ids"] = [*state["ids"], hit["_id"]][-3000:]
        keep(SEEN, state)


keep_fresh()
state = json.loads(SEEN.read_text()) if SEEN.exists() else {"since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ids": []}
print("automation is ready", flush=True)
while True:
    try:
        work(state)
    except (OSError, No, KeyError, ValueError) as error:
        print("error:", type(error).__name__, str(error)[:200], flush=True)
    time.sleep(3)
