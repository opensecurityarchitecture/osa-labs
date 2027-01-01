"""
The staff portal: a web application that keeps every token on its own server. The browser gets a session cookie that no script can read. What the portal
shows comes from the records API, which it calls for the person who is signed in.
"""

import json
import threading
from pathlib import Path

from common import No, keep, keep_fresh, note, serve, stamp
from keycloak import Refused, send
from oidc import SignIn, proof

LOG, API = "/evidence/portal.jsonl", "https://records-api.osa.test:8443"
ASKED = Path("/state/requests.json")
door, turn = SignIn("portal", "https://portal.osa.test:8443", ["records.read", "salaries.read"], LOG), threading.Lock()


def from_api(session, path):
    token = door.token(session)
    try:
        return json.loads(send(API + path, headers={"Authorization": f"DPoP {token}", "DPoP": proof("GET", API + path, token)})[0])
    except Refused as error:
        raise No(error.code, "the records API said: " + error.text[:200]) from None


def ask_app(session, body):
    """Somebody wants an application that isn't on the list. An administrator decides about that, and nobody grants it to themselves."""
    if len(body.get("why", "")) < 10:
        raise No(400, "say why you need it, in a sentence")
    with turn:
        asked = json.loads(ASKED.read_text()) if ASKED.exists() else []
        new = {"id": len(asked) + 1, "who": session["who"], "app": body["app"][:40], "scope": body["scope"][:80], "why": body["why"][:200], "at": stamp(), "waits for": "an identity administrator"}
        keep(ASKED, asked + [new])
    note(LOG, app="portal", event="application asked for", **{k: new[k] for k in ("id", "who", "scope", "why")}, wants=new["app"])
    return new


def answer(call):
    if call.path == "/signed-in":
        return door.finish(call)
    if call.path == "/sign-out" and call.method == "POST":
        return door.sign_out(call)
    session = door.session(call)
    if not session:
        if call.method == "GET":
            return door.begin(call)
        raise No(401, "sign in first")
    note(LOG, app="portal", who=session["who"], asked=f"{call.method} {call.path}", source=call.address)
    if (call.method, call.path) == ("GET", "/"):
        return {"app": "portal", "you": session["who"]}
    if call.method == "GET" and call.path in ("/records", "/salaries"):
        return from_api(session, call.path)
    if (call.method, call.path) == ("POST", "/ask-app"):
        return ask_app(session, call.body)
    if (call.method, call.path) == ("GET", "/requests"):
        if "identity-admin" not in session["roles"]:
            raise No(403, "only identity administrators read these")
        return json.loads(ASKED.read_text())[-10:] if ASKED.exists() else []
    raise No(404, "the portal has no such page")


if __name__ == "__main__":
    keep_fresh()
    print("portal is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None, forms=True)
