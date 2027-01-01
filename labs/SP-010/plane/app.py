"""
What every application here does, whatever it's for. None keeps a password. Each sends people to the sign-in service, checks the answer itself, and decides on
every request. `leave` and `expenses` are this program and nothing more, and they have an account for a person only while the people service says so.
"""

import hashlib
import json
import os
import secrets
import threading
import time
import urllib.parse
from pathlib import Path

from common import No, keep, keep_fresh, note, serve, stamp
from keycloak import LOGIN, REALM, Refused, plainly, send, signed
from tokens import genuine

APP = os.environ["APP"]
ME, OIDC = f"https://{APP}.osa.test:8443", f"{LOGIN}/realms/{REALM}/protocol/openid-connect"
RULES = json.loads(Path("/apps.json").read_text())[APP]   # which role may make which call. What isn't there is refused
STATE, LOG = Path(f"/state/{APP}-accounts.json"), f"/evidence/{APP}.jsonl"
HOLDS = APP in ("leave", "expenses")   # these keep accounts of their own
WORK, FROM_PROGRAMS, SIGNED_IN = {}, {}, {}   # what `hr` and `people` add: what a call does, which program may make which call, and what follows a sign-in
lock, sessions, waiting, used = threading.RLock(), {}, {}, {}
accounts = json.loads(STATE.read_text()) if STATE.exists() else {}
ENTRIES = Path(f"/state/{APP}-entries.json")   # the requests for leave, or the claims
entries = json.loads(ENTRIES.read_text()) if ENTRIES.exists() else []


def to_sign_in(call, client=APP, to=None, **more):
    """Sends the browser to the sign-in service, with a question that only this browser can use the answer to."""
    state, nonce, verifier, mark = (secrets.token_urlsafe(32) for _ in range(4))
    asked = urllib.parse.urlencode({k: v for k, v in call.query.items() if k != "with"})   # "with" is for the sign-in service, and the rest is the person's own question
    with lock:
        for old in [s for s, w in waiting.items() if w["until"] < time.time()]:
            del waiting[old]
        waiting[state] = {"nonce": nonce, "verifier": verifier, "mark": mark, "client": client, "to": to or call.path + (f"?{asked}" if asked else ""), "until": time.time() + 300}
    ask = {"client_id": client, "response_type": "code", "scope": "openid", "redirect_uri": f"{ME}/signed-in", "state": state, "nonce": nonce, "code_challenge_method": "S256",
           "code_challenge": plainly(hashlib.sha256(verifier.encode()).digest())} | ({"kc_idp_hint": call.query["with"]} if call.query.get("with") == "partner" else {}) | more
    return 302, None, {"Location": f"{OIDC}/auth?{urllib.parse.urlencode(ask)}", "Set-Cookie": f"__Host-asked={mark}; Path=/; Secure; HttpOnly; SameSite=Lax"}


def signed_in(call):
    with lock:
        ours = waiting.pop(call.query.get("state"), None)   # each question has one answer
    if not ours or ours["until"] < time.time() or ours["mark"] != call.cookies.get("__Host-asked"):
        raise No(403, "this answer was used before, or belongs to another browser")
    if "code" not in call.query:
        raise No(403, "the sign-in service said no: " + call.query.get("error_description", call.query.get("error", "no reason")))
    now = int(time.time())
    form = {"grant_type": "authorization_code", "code": call.query["code"], "redirect_uri": f"{ME}/signed-in", "code_verifier": ours["verifier"], "client_id": ours["client"],
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": signed({"iss": ours["client"], "sub": ours["client"], "aud": f"{LOGIN}/realms/{REALM}", "jti": secrets.token_hex(16), "iat": now, "exp": now + 30}, "/keys/key.pem", {"kid": "1"})}
    try:
        got = json.loads(send(f"{OIDC}/token", "POST", urllib.parse.urlencode(form).encode())[0])
    except Refused as error:
        raise No(403, "the sign-in service refused the code: " + error.text[:160]) from None
    said = genuine(got["id_token"], ours["client"], ours["nonce"])
    who = account(said)
    if ours["client"] in SIGNED_IN:
        SIGNED_IN[ours["client"]](who)
        return 302, None, {"Location": ME + ours["to"]}   # that sign-in was for one purpose, and opens nothing here
    session = secrets.token_urlsafe(32)
    sessions[session] = {"who": who, "roles": said.get("roles", []), "kind": said.get("kind"), "sid": said.get("sid"), "level": said.get("acr"), "until": time.time() + 3600}
    note(LOG, app=APP, who=who, event="signed in", source=call.address, level=said.get("acr"))
    return 302, None, {"Location": ME + ours["to"], "Set-Cookie": f"__Host-session={session}; Path=/; Secure; HttpOnly; SameSite=Lax"}


def account(said):
    """A person needs an account here that is open. A partner's people have theirs at the partner, so the sign-in alone is enough."""
    who = said["preferred_username"]
    if HOLDS and said.get("kind") != "partner" and not accounts.get(who, {}).get("active"):
        raise No(403, f"{who} has no open account in {APP}")
    return who


def decide(call):
    """Every request, on its own: who asks, and whether one of their roles may do this."""
    if call.token:
        said = genuine(call.token, APP)
        who, roles = account(said), said.get("roles", [])
        with lock:
            if said["jti"] in used:
                raise No(401, "this token was used before")
            used[said["jti"]] = time.time()
    else:
        session = sessions.get(call.cookies.get("__Host-session"))
        if not session or session["until"] < time.time():
            if call.method == "GET":
                return to_sign_in(call)
            raise No(401, "sign in first")
        who, roles = session["who"], session["roles"]
        if call.address.startswith("203.0.113.") and session["kind"] != "partner" and session["level"] != "2":
            if call.method == "GET":   # a session that began in the office goes on outside with the second key
                return to_sign_in(call)
            raise No(401, "from outside this takes your second key as well. Open the application again")
        if who in accounts and not accounts[who]["active"]:
            raise No(403, f"{who} has no open account in {APP}")
    may = RULES.get(f"{call.method} {call.path}", [])
    good = bool(set(may) & set(roles))
    note(LOG, app=APP, who=who, asked=f"{call.method} {call.path}", answer="yes" if good else "no", roles=roles, source=call.address)
    if not good:
        raise No(403, f"{who} may not do this. It takes the role {' or '.join(may) or 'that nobody has'}")
    work = WORK.get(f"{call.method} {call.path}")
    return work(call, who) if work else {"app": APP, "you": who, "roles": roles, "did": f"{call.method} {call.path}"}


def enter(call, who):
    with lock:
        entries.append({"number": len(entries) + 1, "who": who, "at": stamp(), **{str(k)[:20]: str(v)[:120] for k, v in list(call.body.items())[:8] if k not in ("number", "who", "at")}})
        keep(ENTRIES, entries)
        return {"app": APP, "you": who, "did": f"{call.method} {call.path}", "number": entries[-1]["number"]}


def mine(call, who):
    return {"app": APP, "you": who, "did": f"{call.method} {call.path}", "mine": [e for e in entries if e["who"] == who][-20:]}


if HOLDS:
    WORK |= {"POST /ask": enter, "POST /raise": enter, "GET /mine": mine}


def sign_out(call):
    """The sign-in service ends a session, and tells each application where it was in use."""
    said = genuine(call.body["logout_token"], APP)
    if "http://schemas.openid.net/event/backchannel-logout" not in said.get("events", {}) or "nonce" in said or said["jti"] in used:
        raise No(400, "that isn't a sign-out, or it was used before")
    used[said["jti"]] = time.time()
    ended = [s for s, d in list(sessions.items()) if d["sid"] == said.get("sid")]
    for session in ended:
        note(LOG, app=APP, who=sessions.pop(session)["who"], event="session ended by the sign-in service")
    return {"ended": len(ended)}


def end(who):
    """Ends the sessions that somebody has here."""
    ended = [s for s, d in list(sessions.items()) if d["who"] == who]
    for session in ended:
        sessions.pop(session, None)
        note(LOG, app=APP, who=who, event="session ended by the people service")
    return {"ended": len(ended)}


def scim(call):
    """The accounts here, which only the people service may change."""
    if call.program != "people":
        raise No(403, "only the people service manages accounts here")
    if call.method == "GET":
        return {"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": len(accounts), "Resources": [{"id": who, "userName": who, "active": a["active"]} for who, a in accounts.items()]}
    who = call.body["userName"] if call.method == "POST" else call.path.rsplit("/", 1)[-1]
    active = call.body["active"] if call.method == "POST" else next(o["value"] for o in call.body["Operations"] if o["path"] == "active")
    with lock:
        accounts[who] = {"active": bool(active)}
        keep(STATE, accounts)
    if not active:
        end(who)
    note(LOG, app=APP, who=who, event="account open" if active else "account closed", by=call.program)
    return {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "id": who, "userName": who, "active": bool(active)}


FROM_PROGRAMS["POST /forget"] = ("people", lambda call: end(call.body["who"]))


def answer(call):
    if call.path == "/signed-in":
        return signed_in(call)
    if call.path == "/sign-out" and call.method == "POST":
        return sign_out(call)
    if HOLDS and call.path.startswith("/scim/v2/Users"):
        return scim(call)
    if f"{call.method} {call.path}" in FROM_PROGRAMS:
        program, work = FROM_PROGRAMS[f"{call.method} {call.path}"]
        if call.program != program:
            raise No(403, f"only {program} may do this")
        return work(call)
    return decide(call)


if __name__ == "__main__":
    keep_fresh()
    print(f"{APP} is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None, forms=True)   # a program shows a certificate, and a person what the sign-in service gave them
