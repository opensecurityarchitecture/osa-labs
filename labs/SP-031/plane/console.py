"""The alert queue. People sign in with a certificate from the monitoring platform's own authority, which the company's sign-in has no say in.

A high alert pages the analyst on duty and opens a case. The case carries the queue's signature.
"""

import json
import os
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, program_call, serve, sign, stamp
from monitoring import more, tell

STORE, DUTY, AGAIN = Path("/state/alerts.json"), os.environ["ON_DUTY"].split(","), int(os.environ["PAGE_AGAIN_AFTER"])
alerts, last_test, lock = json.loads(STORE.read_text()) if STORE.exists() else [], [time.time()], threading.Lock()


def page(who, text):
    with open(f"/phones/{who}/messages", "a") as phone:
        phone.write(f"{stamp()} {text}\n")
    note("/evidence/pages.jsonl", to=who, text=text)


def change(alert, **what):
    """One change at a time, since a new alert, a decision and a second page can come in the same moment."""
    with lock:
        alert.update(what)
        keep(STORE, alerts)


def hand_over(alert):
    """To incident response, once: what was seen, where, when, and what is done already."""
    body = json.dumps({"alert": alert["id"], "title": alert["title"], "severity": alert["level"], "machine": alert["machine"], "owner": alert["owner"], "vital": alert["vital"],
                       "seen": alert["time"], "handed over": stamp(), "actions": alert["actions"]}).encode()
    change(alert, case=program_call("https://cases.osa.test:8443/cases", "POST", body, {"X-Signature": sign(body, "/keys/case-key.pem")})["case"])


def add(found):
    if found["title"] == "Test event":
        last_test[0] = time.time()
        return {"id": None}
    with lock:
        alert = {"id": len(alerts) + 1, "queued": stamp(), "decision": None, "case": None, **found}
        if alert["planned"]:
            alert["decision"] = {"by": "automation", "at": stamp(), "text": f"planned: {alert['planned']}"}
        alerts.append(alert)
        keep(STORE, alerts)
    if alert["level"] in ("high", "critical") and not alert["planned"]:
        page(DUTY[0], f"alert {alert['id']}: {alert['title']} on {alert['machine']}")
        change(alert, paged=time.time())
        try:
            hand_over(alert)
        except (OSError, No) as error:
            print("the case waits:", str(error)[:120], flush=True)
    return {"id": alert["id"]}


def page_again():
    """Nobody answered, so the next person on the list hears it. A case that couldn't be opened is tried again."""
    while time.sleep(3) or True:
        for alert in list(alerts):
            if alert.get("paged") and not alert["case"]:
                try:
                    hand_over(alert)
                except (OSError, No):
                    continue
            if alert.get("paged") and not alert["decision"] and not alert.get("again") and time.time() - alert["paged"] > AGAIN:
                change(alert, again=True)
                page(DUTY[1], f"alert {alert['id']} waits for {DUTY[0]}: {alert['title']} on {alert['machine']}")


def answer(call):
    if call.program == "automation":
        return add(call.body) if call.method == "POST" else alerts[-200:]
    if call.program in more() and call.method == "GET":
        return alerts[-200:]
    if call.program == "platform-watch" and call.path == "/last-test":
        return {"seconds": round(time.time() - last_test[0])}
    if call.issuer != "monitoring CA":
        who = call.person or call.program
        tell("company-account-refused", f"{who} tried the monitoring sign-in from {call.address} with an account of the company", program="console")
        raise No(403, "the monitoring platform has a sign-in of its own, and an account of the company doesn't open it")
    if call.path.startswith("/rules"):
        tell("rule-edit-refused", f"{call.person} tried to change a rule in the console", program="console")
        raise No(403, "rules change in the repository security/detections, with a test and a second person. Nobody changes one here")
    parts = call.path.strip("/").split("/")
    if parts == ["alerts"]:
        return [{k: a[k] for k in ("id", "time", "level", "title", "machine", "decision", "case")} for a in alerts[-30:]]
    alert = next((a for a in alerts if str(a["id"]) == parts[1]), None)
    if not alert:
        raise No(404, "no such alert")
    if call.method == "GET":
        return alert
    if parts[2:] == ["decision"] and call.body.get("text"):
        change(alert, decision={"by": call.person, "at": stamp(), "text": call.body["text"]})
        note("/evidence/decisions.jsonl", alert=alert["id"], **alert["decision"])
        return alert["decision"]
    raise No(400, "a decision needs its reason in words")


keep_fresh()
threading.Thread(target=page_again, daemon=True).start()
print("console is ready", flush=True)
serve(answer, callers="/lab/people.pem")
