"""
Reads what the sign-in service records: each sign-in, and each change to the service itself. A change that could let somebody in raises an alert, with the
name of whoever made it, and Omar has the case. It also says so when it has seen nothing for a minute, because a watch that is dead is quiet too.
"""

import json
import os
import time
from pathlib import Path

from common import note, stamp
from keycloak import Client

CHANGES, SIGN_INS, ALERTS, STATE = "/evidence/changes.jsonl", "/evidence/sign-ins.jsonl", "/evidence/alerts.jsonl", Path("/evidence/watch.json")
SILENT = int(os.environ.get("SILENT_AFTER", "60"))   # seconds
SERIOUS = {"IDENTITY_PROVIDER": "a partner that people can sign in through", "IDENTITY_PROVIDER_MAPPER": "what a partner's people may do", "COMPONENT": "the signing keys, or where accounts come from",
           "AUTH_FLOW": "how people prove who they are", "AUTH_EXECUTION": "how people prove who they are", "AUTH_EXECUTION_FLOW": "how people prove who they are", "AUTHENTICATOR_CONFIG": "how people prove who they are",
           "REQUIRED_ACTION": "how sign-in methods are made", "REALM": "the settings of the sign-in service", "CLIENT": "an application", "CLIENT_ROLE_MAPPING": "an administrator's rights", "USER_PROFILE": "what every account has to say"}
me, names, seen = Client("watch", key="/keys/key.pem"), {}, {}


def name(who):
    """Whoever did it: a person, or one of the programs. The setup's own account belongs to the server as a whole, and not to our people."""
    user = who.get("userId")
    if user and user not in names:
        got = me.admin(f"/users/{user}", fine=(404,))
        names[user] = got["username"].removeprefix("service-account-") if got else "the setup"
    return names.get(user, "nobody")


def fresh(kind, since):
    """Each record once, the oldest first."""
    out = []
    for record in me.admin(f"/{kind}?max=200"):
        mark = record.get("id") or json.dumps(record, sort_keys=True)
        if record["time"] >= since and mark not in seen:
            seen[mark] = record["time"]
            out.append(record)
    return sorted(out, key=lambda r: r["time"])


def look(since):
    for r in fresh("admin-events", since):
        by, what = name(r.get("authDetails", {})), {"did": r["operationType"], "to": r["resourceType"], "path": r.get("resourcePath")}
        note(CHANGES, at=stamp(r["time"] / 1000), by=by, source=r.get("authDetails", {}).get("ipAddress"), **what)
        if r["resourceType"] in SERIOUS and not r.get("error"):
            note(ALERTS, alert="the sign-in service was changed", concerns=SERIOUS[r["resourceType"]], by=by, case="omar", **what)
    for r in fresh("events", since):
        note(SIGN_INS, at=stamp(r["time"] / 1000), event=r["type"], who=(r.get("details") or {}).get("username") or name(r), app=r.get("clientId"), source=r.get("ipAddress"), error=r.get("error"))


if __name__ == "__main__":
    since, last, told = json.loads(STATE.read_text())["since"] if STATE.exists() else int(time.time() * 1000), time.time(), False
    print("the watch runs", flush=True)
    while True:
        try:
            look(since)
            last, told, since = time.time(), False, max(since, int(time.time() * 1000) - 120000)
            for mark in [m for m, at in seen.items() if at < since]:
                del seen[mark]
            STATE.write_text(json.dumps({"since": since, "looked": stamp()}))
        except Exception as error:   # whatever it is, the next round comes, and a long silence is an alert
            print(type(error).__name__, error, flush=True)
            if time.time() - last > SILENT and not told:
                told = True
                note(ALERTS, alert=f"the watch hasn't seen the sign-in service for {SILENT} seconds", why=f"{type(error).__name__} {error}"[:200], case="omar")
        time.sleep(4)
