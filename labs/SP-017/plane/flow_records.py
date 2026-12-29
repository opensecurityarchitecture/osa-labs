"""The records of the traffic. The firewall adds to them, people read them, and nobody changes them, a firewall administrator least of all."""

import json
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, serve
from rules import ADMINISTRATION

RECORDS, ALERTS, PAIRS = "/evidence/records.jsonl", "/evidence/alerts.jsonl", Path("/state/pairs.json")
WRITERS, READERS = {"zone-firewall", "ledger-db-guard", "policy"}, {"omar", "noor", "nils"}
plan = json.loads(Path("/plan.json").read_text())
machines = plan["machines"]
pairs, said, turn = set(map(tuple, json.loads(PAIRS.read_text()))) if PAIRS.exists() else set(), {}, threading.Lock()


def alert(title, once=60, **about):
    key = (title, about.get("from"), about.get("to"), about.get("port"))
    if time.time() - said.get(key, 0) > once:
        said[key] = time.time()
        note(ALERTS, title=title, **about)


def look(record):
    source, target, port = record["from"], record["to"], record.get("port")
    server = lambda name: machines.get(name, {}).get("zone") not in (None, "users")
    about = {"from": source, "to": target, "port": port, "answer": record["answer"]}
    if record["answer"] == "refused" and port in ADMINISTRATION and source != plan["gateway"]:
        alert("Administration port tried from outside the gateway", **about)
    elif record["answer"].startswith("refused") and server(source):
        alert("A server tried a connection that no rule names", **about)
    if record["answer"] == "allowed" and server(source) and server(target) and (source, target) not in pairs:
        pairs.add((source, target))
        keep(PAIRS, sorted(pairs))
        alert("Two servers connect for the first time", **about)


def answer(call):
    who = call.program or call.person
    if call.path == "/records" and call.method == "POST" and (call.program in WRITERS or str(call.program).endswith("-firewall")):
        with turn:
            for record in call.body:
                note(RECORDS, **{**record, "sent by": call.program})
                if "event" in record:
                    alert(record["event"], **{k: v for k, v in record.items() if k not in ("event", "time")})
                else:
                    look(record)
        return {"kept": len(call.body)}
    if call.method == "GET" and call.person in READERS and call.path in ("/records", "/alerts"):
        file = Path(RECORDS if call.path == "/records" else ALERTS)
        lines = [json.loads(line) for line in file.read_text().splitlines()] if file.exists() else []
        wanted = [r for r in lines if all(call.query[k] in str(r.get(k, "")) for k in ("from", "to", "answer", "title") if k in call.query)]
        return wanted[-int(call.query.get("last", 20)):]
    if call.method in ("PUT", "DELETE", "POST"):
        alert("Somebody tried to change the records", once=0, who=who, asked=f"{call.method} {call.path}")
        raise No(403, "records are only added, and only by the firewall")
    raise No(403, f"{who} doesn't read these records")


keep_fresh()
print("flow-records is ready", flush=True)
serve(answer)
