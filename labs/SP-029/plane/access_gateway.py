"""
The access gateway. It opens one application at a time, and nothing else: for a computer that shows its certificate, a person who signed in with a passkey, and a grant of
the decision point's for the two of them. It keeps every connection in its hands, so it can close one. The applications call it, and it has no way to them.
  8443  people, from everywhere alike
  8444  the decision point and security operations: end sessions, ask again, make sessions longer in an outage
  8445  the connectors, which wait here for work
"""

import base64
import hashlib
import queue
import re
import secrets
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from common import No, keep_fresh, program_call, serve
from keycloak import signed, unpacked
from oidc import SignIn
from zero import DECIDES, HOUR, Settings, Tell

HOME, HEALTH, SECOND = "https://access-gateway.osa.test:8443", "https://device-health.osa.test:8443/report", "/keys/emergency.pem"
CONNECTORS = {"plans": ("plans",), "office-apps": ("news", "trial", "repairs")}   # which program brings which applications
SENT_ON = ("accept", "content-type", "x-person", "x-roles", "x-note")             # what a browser may send to an application. The connector takes out the names that speak about the person
door, tell, settings = SignIn("access-gateway", HOME, [], "/evidence/access-gateway.jsonl"), Tell("/evidence/access-gateway.jsonl"), Settings()
BROUGHT = {app: program for program, apps in CONNECTORS.items() for app in apps}
away, turn, work, jobs, asked = {"at": 0}, threading.RLock(), {program: queue.Queue(200) for program in CONNECTORS}, {}, {}
accounts = {f.stem: f.read_text() for f in Path("/keys/accounts").glob("*.pub")}   # the emergency accounts' own keys, which the gateway checks without anybody's help
emergencies = {}


def short(session):   # what a record says about a session. The cookie itself never gets there
    return hashlib.sha256(session.encode()).hexdigest()[:16]


def ask(name, session, app, action, address):
    """One question to the decision point. A yes is kept until its grant runs out."""
    question = {"subject": {"type": "user", "id": session["who"], "properties": {"roles": session["roles"], "method": "passkey" if "hwk" in session["how"] else None, "signed_in": session["since"]}},
                "action": {"name": action}, "resource": {"type": "application", "id": app}, "context": {"device": {"id": session["device"], "serial": session["serial"]}, "address": address}}
    if settings.at < away["at"] and time.time() < away["at"] + 10:   # a page has many parts, and each would wait for the same silence. Its settings say when it is back
        raise No(503, "no decision, so nothing opens: the decision point is away")
    try:
        got = program_call(f"{DECIDES}/access/v1/evaluation", "POST", question, wait=4)
    except (OSError, No) as error:
        print("no decision:", type(error).__name__, getattr(error, "code", ""), getattr(error, "why", None) or error, flush=True)
        if getattr(error, "code", 500) >= 500:   # a refusal to answer this one question says nothing about the next
            away["at"] = time.time()
        raise No(503, f"no decision, so nothing opens: {type(error).__name__}") from None
    if got["decision"] is not True:
        session["grants"].pop((app, action), None)
        return got["context"]
    now, new = time.time(), (app, action) not in session["grants"]
    session["grants"][app, action] = {"grant": got["context"]["grant"], "until": now + got["context"]["seconds"] - 1, "id": got["context"]["id"]}
    if new:
        tell(event="session opened", session=name, decision=got["context"]["id"], who=session["who"], app=app, action=action, device=session["device"], address=address)
    return got["context"]


def close(names, why):
    """Drops what is open, at once. The downloads look here for each piece."""
    ended = 0
    with turn:
        for cookie, session in list(door.sessions.items()) + list(emergencies.items()):
            if names(session):
                session["until"], ended = 0, ended + 1
                door.sessions.pop(cookie, None), emergencies.pop(cookie, None)
                tell(event="session closed", session=short(cookie), who=session["who"], device=session.get("device"), why=why)
    return {"closed": ended}


def grant(cookie, session, app, action, address):
    """A grant that is still good, or the reason why there is none. In an outage the ones that security operations made longer go on."""
    with session["lock"]:   # its own, since the decision point can take seconds to fail, and closing a session must never wait for that
        held = session["grants"].get((app, action))
        if held and time.time() < held["until"]:
            return held["grant"]
        if "account" in session:   # an emergency session has the one grant that it began with
            raise No(403, "the emergency session is over, or was opened for another application")
        try:
            said = ask(short(cookie), session, app, action, address)
        except No:
            if held and time.time() < (longer := session.get("longer", {}).get("until", 0)):
                now, by = int(time.time()), session["longer"]["by"]
                held["grant longer"] = held.get("grant longer") or signed({"iat": now, "exp": int(longer), "by": by, "grant": held["grant"]}, SECOND, {"typ": "extension+jwt", "kid": "second"})
                return held["grant longer"]
            raise
        if (app, action) not in session["grants"]:
            raise No(403, said["reason"]) if "needs" not in said else Again(said["reason"])
        return session["grants"][app, action]["grant"]


class Again(No):
    """The person has to prove once more that they are here."""

    def __init__(self, why):
        super().__init__(401, why)


def through(call, cookie, session, app, action):
    """Hands one request to the application's connector, and gives back what comes, piece by piece."""
    token = grant(cookie, session, app, action, call.address)
    job, back = secrets.token_hex(12), queue.Queue(40)
    jobs[job] = {"app": app, "back": back, "live": lambda: session["until"] > time.time()}
    rest = call.path[len(app) + 1:] or "/"
    order = {"app": app, "job": job, "method": call.method, "path": rest, "grant": token, "action": action, "body": call.body if call.method == "POST" else None,
                   "headers": {k: v for k, v in call.headers.items() if k.lower() in SENT_ON}, "until": time.time() + 10}
    try:
        work[BROUGHT[app]].put(order, timeout=2)
        first = back.get(timeout=15)
    except (queue.Empty, queue.Full):
        jobs.pop(job, None)
        raise No(502, "the application doesn't answer") from None
    tell(event="request", session=short(cookie), who=session["who"], app=app, action=action, path=rest[:80], status=first["status"], device=session["device"])
    if first["last"]:
        jobs.pop(job, None)
        return first["status"], base64.b64decode(first["piece"]).decode(), {"Content-Type": first["type"]}

    def pieces():
        sent, why, quiet = 0, "the browser went away", time.time() + 30
        try:
            got = first
            while True:
                piece = base64.b64decode(got["piece"])
                sent += len(piece)
                yield piece
                if got["last"]:
                    why = "the application finished"
                    return
                while True:   # the next piece, or the end of the session or of the grant, whichever comes first
                    if session["until"] <= time.time():
                        why = "the session was closed"
                        return
                    try:
                        grant(cookie, session, app, action, call.address)
                    except No as no:
                        why = no.why
                        return
                    try:
                        got, quiet = back.get(timeout=0.5), time.time() + 30
                        break
                    except queue.Empty:
                        if time.time() > quiet:
                            why = "the application went quiet"
                            return
        finally:
            jobs.pop(job, None)
            tell(event="download ended", session=short(cookie), who=session["who"], app=app, bytes=sent, why=why)
    return first["status"], pieces(), {"Content-Type": first["type"]}


def report(call):
    """A computer's report on its own health goes on as it is. The computer signed it, and this gateway can't change it."""
    return program_call(HEALTH, "POST", {"device": call.device, "report": call.body["report"]})


def emergency(call):
    """Opens a listed application without the decision point and without the sign-in service. The account's key signs a question of ours."""
    way = settings.now["emergency"]
    if call.path == "/emergency/ask" and call.method == "POST":
        with turn:
            for old in [n for n, until in asked.items() if until < time.time()]:
                del asked[old]
            asked[n := secrets.token_urlsafe(32)] = time.time() + 60
        return {"sign": n}
    account, app = call.body["account"], call.body["app"]
    if call.device not in way["devices"]:
        raise No(403, "the emergency way starts at an administrator's computer")
    if account not in way["accounts"] or account not in accounts:
        raise No(403, "there is no such emergency account")
    with turn:
        if asked.pop(call.body["signed"], 0) < time.time():
            raise No(403, "this question was answered before, or is too old")
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "key").write_text(accounts[account])
        Path(folder, "seal").write_bytes(unpacked(call.body["seal"]))
        text = f"{call.body['signed']} {account} {app} {call.serial}".encode()
        if subprocess.run(["openssl", "dgst", "-sha384", "-verify", f"{folder}/key", "-signature", f"{folder}/seal"], input=text, capture_output=True, timeout=10).returncode:
            tell(event="emergency refused", who=account, device=call.device, app=app, address=call.address)
            raise No(403, "the account's key didn't sign this")
    if app not in way["applications"]:
        tell(event="emergency refused", who=account, device=call.device, app=app, address=call.address)
        raise No(403, "the emergency way doesn't lead to this application")
    now, cookie = int(time.time()), secrets.token_urlsafe(32)
    grants = {(app, action): {"until": now + way["seconds"], "id": None, "grant": signed({"iss": HOME, "aud": app, "sub": account, "action": action, "device": call.device, "serial": call.serial, "iat": now, "exp": now + way["seconds"],
              "jti": secrets.token_hex(12)}, SECOND, {"typ": "emergency+jwt", "kid": "second"})} for action in ("read", "change")}
    emergencies[cookie] = {"who": account, "account": account, "roles": [], "device": call.device, "serial": call.serial, "until": now + way["seconds"], "grants": grants, "lock": threading.RLock()}
    tell(event="emergency", session=short(cookie), who=account, device=call.device, app=app, address=call.address)
    return 200, {"open": f"{HOME}/{app}/", "for": f"{way['seconds']} s"}, {"Set-Cookie": f"__Host-session={cookie}; Path=/; Secure; HttpOnly; SameSite=Strict"}


def people(call):
    if (call.method, call.path) == ("POST", "/sign-out"):   # from the sign-in service, which signed it and has no computer of ours
        return door.sign_out(call)
    if not call.device:
        raise No(403, "show the certificate of a computer that we manage")
    if call.serial in settings.now["lost"]:
        raise No(403, "this computer's certificate was taken back")
    if (call.method, call.path) == ("POST", "/device-report"):
        return report(call)
    if call.path.startswith("/emergency"):
        return emergency(call)
    if call.path == "/signed-in":
        code, said, more = door.finish(call)
        cookie = re.search(r"__Host-session=([^;]+)", more["Set-Cookie"])[1]
        door.sessions[cookie].update(device=call.device, serial=call.serial, grants={}, lock=threading.RLock(), opened=time.time())
        tell(event="signed in", session=short(cookie), who=door.sessions[cookie]["who"], how=door.sessions[cookie]["how"], device=call.device, address=call.address)
        return code, said, more
    cookie = call.cookies.get("__Host-session", "")
    session = emergencies.get(cookie) or door.session(call)
    if session and session.get("serial") != call.serial:
        tell(event="refused", session=short(cookie), device=call.device, address=call.address, why="a session of another computer's")
        raise No(403, "this session belongs to another computer")
    app = call.path.split("/")[1]
    if not session or session["until"] <= time.time():
        if call.method == "GET":
            return door.begin(call)
        raise No(401, "sign in first")
    if app not in BROUGHT:
        raise No(404, "there is no such application")
    try:
        return through(call, cookie, session, app, "read" if call.method == "GET" else "change")
    except Again as no:
        if call.method != "GET":
            raise
        if session.get("changed") and time.time() - session["opened"] < 60:   # it was asked for a moment ago, and that didn't help
            raise No(403, no.why) from None
        tell(event="fresh sign-in wanted", session=short(cookie), who=session["who"], app=app, why=no.why)
        door.sessions.pop(cookie, None)
        return door.begin(call, prompt="login")


def command(call):
    by = call.person or call.program
    if by not in ("omar", "decision-point"):
        raise No(403, "the decision point and security operations end sessions, and nobody else")
    if (call.method, call.path) == ("GET", "/sessions"):
        with turn:
            return [{"session": short(c), "who": s["who"], "device": s.get("device"), "open": sorted({a for a, _ in s.get("grants", {})}), "ends in": f"{max(0, int(s['until'] - time.time()))} s"}
                    for c, s in [*door.sessions.items(), *emergencies.items()] if s["until"] > time.time()]
    if (call.method, call.path) == ("POST", "/end"):
        want = {k: call.body[k] for k in ("who", "device") if k in call.body}
        if not want and call.body.get("all") is not True:
            raise No(400, "say whose sessions, or which computer's, or all")
        return close(lambda s: all(s.get(k) == v for k, v in want.items()), call.body.get("why", f"closed by {by}")[:120])
    if (call.method, call.path) == ("POST", "/ask-again"):   # the policy or a computer's risk changed: each open application needs a new yes
        with turn:
            for cookie, session in list(door.sessions.items()):
                if "device" in call.body and session.get("device") != call.body["device"]:
                    continue
                for app, action in list(session.get("grants", {})):
                    session["grants"][app, action]["until"] = 0
                tell(event="asked again", session=short(cookie), who=session["who"], why=call.body.get("why", "")[:120])
        return {"asked": True}
    if (call.method, call.path) == ("POST", "/longer") and by == "omar":
        minutes = int(call.body["minutes"])
        if not 1 <= minutes * 60 <= HOUR or len(call.body.get("why", "")) < 10:
            raise No(400, "an hour at the most, and a reason in a sentence")
        with turn:
            for session in door.sessions.values():
                session["longer"] = {"until": time.time() + minutes * 60, "by": by}
        tell(event="sessions made longer", by=by, minutes=minutes, why=call.body["why"][:200])
        return {"open sessions go on for": f"{minutes} minutes, if the decision point stays away"}
    raise No(404, "nothing here answers to that")


def connector(call):
    """A connector fetches work, and brings back what the application said."""
    if call.program not in CONNECTORS:
        raise No(403, "this program brings no application")
    if (call.method, call.path) == ("POST", "/next"):
        try:
            job = work[call.program].get(timeout=8)
        except queue.Empty:
            return {}
        return job if job["until"] > time.time() and job["job"] in jobs else {}
    if (call.method, call.path) == ("POST", "/done"):
        job = jobs.get(call.body["job"])
        if not job or BROUGHT[job["app"]] != call.program or not job["live"]():
            return {"go on": False}
        try:
            job["back"].put({k: call.body[k] for k in ("status", "type", "piece", "last")}, timeout=5)
        except queue.Full:
            return {"go on": False}
        return {"go on": True}
    raise No(404, "nothing here answers to that")


if __name__ == "__main__":
    keep_fresh()
    settings.follow()
    threading.Thread(target=serve, args=(command,), kwargs={"port": 8444, "known": None}, daemon=True).start()
    threading.Thread(target=serve, args=(connector,), kwargs={"callers": "/lab/identity-root.pem", "port": 8445, "known": None}, daemon=True).start()
    print("access-gateway is ready", flush=True)
    serve(people, pair=("/keys/access.pem", "/keys/access-key.pem"), callers="/lab/devices.pem", known=None, forms=True)
