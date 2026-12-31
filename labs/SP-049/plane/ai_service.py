"""The checks between the monitoring platform and the models. It scores each alert, marks what a stranger may have written, asks a model, and checks the answer.

The model itself runs in a container without a network. It has a socket, and this program is the only one at the other end.
"""

import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from common import No, keep_fresh, note, program_call, serve, signed, stamp
from s3 import Archive
from shared import CVE, RECORD, SCHEMA, Masks, canonical, checked, closed, fits, marked, record_id, score

GATE, REGISTER = "https://ai-gate.osa.test:8443", "https://ai-register.osa.test:8443"
PEOPLE, LOOKUPS = json.loads(Path("/people.json").read_text()), json.loads(Path("/lookups.json").read_text())
MODEL, SOCKET, DAILY = Path("/model"), "/run/model/model.sock", int(os.environ["CHECK_AGAIN_AFTER"])
archive, turn, checked_at, told = Archive("assistant", Path("/keys/archive.key").read_text().strip()), threading.Lock(), {}, set()
now = {"version": None, "why": "no version yet"}


def report(event, message):
    """An event for the monitoring platform, once for each cause."""
    if message not in told:
        told.add(message)
        try:
            program_call(f"{GATE}/events", "POST", {"event": event, "message": message})
        except (OSError, No):
            told.discard(message)


def file_hash(path):
    """The model is a file of a few gigabytes. It is read again when it changes, and once a day in any case."""
    about = path.stat()
    known = checked_at.get(path)
    if not known or known["file"] != (about.st_size, about.st_mtime_ns) or time.time() - known["at"] > DAILY:
        with open(path, "rb") as file:
            known = checked_at[path] = {"file": (about.st_size, about.st_mtime_ns), "at": time.time(), "is": hashlib.file_digest(file, "sha256").hexdigest()}
    return known["is"]


def approved():
    """Only the version that two people approved. Its signature and the hash of the model are checked before each piece of work."""
    try:
        version = program_call(f"{REGISTER}/current")
        if not signed(canonical(version["signed"]), version["signature"], f"/lab/{version['approved by']}.pub") or version["approved by"] == version["signed"]["by"]:
            raise ValueError(f"version {version['signed']['number']} in the register doesn't carry the signature of its approver")
        local = version["signed"]["content"]["models"]["local"]
        if (found := file_hash(MODEL / local["file"])) != local["sha256"]:
            raise ValueError(f"the model file {local['file']} isn't the approved one: {found[:12]} instead of {local['sha256'][:12]}")
        now.update({"version": version["signed"], "why": None})
    except (OSError, KeyError, ValueError, No) as error:
        now.update({"version": None, "why": str(getattr(error, "why", error))[:300]})
        if isinstance(error, ValueError):
            report("ai-version-refused", now["why"])
    if not now["version"]:
        raise No(503, f"the AI is out of use: {now['why']}")
    return now["version"]


class Local(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def live(kind, text="", **about):
    """What `ai watch` shows: each step as it happens. The text is masked, as the model gets it."""
    with open("/evidence/live.jsonl", "a") as file:
        file.write(json.dumps({"time": stamp(), "kind": kind, "text": text, **about}) + "\n")


def ask_model(engine, content, messages, longest=700):
    """The same request to either model. The vendor's has to be the version that was agreed."""
    about = content["models"][engine]
    body = json.dumps({"model": about["name"], "messages": messages, "temperature": 0, "seed": 1, "max_tokens": longest, "stream": engine == "local", "response_format": {"type": "json_schema", "json_schema": {"name": "answer", "strict": True, "schema": SCHEMA}}}).encode()
    if engine == "local":
        with turn:
            line = Local("model", timeout=240)
            line.request("POST", "/v1/chat/completions", body, {"Content-Type": "application/json"})
            got = line.getresponse()
            if got.status != 200:
                raise No(502, f"the model answers {got.status}")
            words = []   # the model's words arrive one by one, and whoever watches sees them at once
            for piece in got:
                if piece.startswith(b"data: {"):
                    choice = (json.loads(piece[6:])["choices"] or [{"delta": {}}])[0]
                    if new := choice["delta"].get("content"):
                        words.append(new)
                        live("word", new)
            return "".join(words)
    ask = urllib.request.Request(f"https://{about['address']}/v1/chat/completions", body, {"Content-Type": "application/json", "Authorization": "Bearer " + Path("/keys/vendor.key").read_text().strip()})
    with urllib.request.urlopen(ask, context=ssl.create_default_context(cafile="/lab/vendor-ca.pem"), timeout=60) as got:
        said = json.load(got)
        if said["model"] != about["name"] or got.headers.get("X-Region") != about["region"]:
            why = f"the vendor answered with {said['model']} from {got.headers.get('X-Region')}, and {about['name']} from {about['region']} is agreed"
            report("ai-vendor-changed", why)
            raise No(502, why)
        return said["choices"][0]["message"]["content"]


class Blind(No):
    """The AI may not read the archive. It says so, since an alert without the records around it looks harmless."""


def fetch(name):
    code, data, _ = archive.call("GET", f"/logs/{name}")
    if code != 200:
        raise OSError(f"the archive answers {code} for {name}")
    return data


def allowed(read, *what):
    try:
        return read(*what)
    except OSError as error:
        raise Blind(502, f"the AI can't read the records, so it gives no judgement: {error}") from None


def search(words, content, host=None):
    """The archive through an account that can only read, with a limit on rows and on time. The newest records come first."""
    limits, begun, found, read = content["limits"], time.time(), {}, 0
    for name in reversed(allowed(archive.names)[-limits["files"]:]):
        if len(found) >= limits["rows"] or time.time() - begun > limits["seconds"]:
            break
        for line in reversed(allowed(fetch, name).decode(errors="replace").splitlines()):
            read += 1
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("message") == "still here":   # a heartbeat tells an analyst nothing
                continue
            if host in (None, record.get("host")) and words.lower() in f"{record.get('host')} {record.get('program')} {record.get('message')}".lower() and len(found) < limits["rows"]:
                found[record_id(record)] = {k: record.get(k) for k in ("time", "host", "program", "message")}
    note("/evidence/searches.jsonl", words=words, host=host, rows=len(found), read=read, seconds=round(time.time() - begun, 1))
    return found


def think(engine, version, alert, records, question=None):
    """Asks the model, and lets it search a few times more. What comes back is checked by code, whatever the model was told."""
    content, masks, removed = version["content"], Masks(PEOPLE), []
    for turn_number in range(content["limits"]["searches"] + 1):
        nonce, last = secrets.token_hex(4), turn_number == content["limits"]["searches"]
        data = "\n".join(marked(name, r, masks, nonce, content["limits"]["characters"]) for name, r in records.items())
        listed = "; ".join(f"{t} {name}" for t, name in LOOKUPS["techniques"].items())
        words = f"{content['prompt']}\nThe techniques you may name: {listed}.\nData stands between <data-{nonce}> and </data-{nonce}>." + (" No more searches: leave search empty." if last else "")
        messages = [{"role": "system", "content": words}, {"role": "user", "content": f"{masks.on(question) if question else 'Assess alert ' + alert['name'] + '.'}\n{data}"}]
        begun = time.time()
        live("asked", messages[1]["content"], alert=alert["name"], engine=engine, records=len(records))
        text = ask_model(engine, content, messages)
        live("answered", text if engine == "rented" else "", seconds=round(time.time() - begun, 1))
        note("/evidence/ai.jsonl", alert=alert["name"], engine=engine, version=version["number"], seconds=round(time.time() - begun, 1), sent=messages, got=text)
        try:
            answer = json.loads(text)
        except ValueError:
            answer = None
        if not fits(answer):
            return None, ["the answer didn't have the agreed form"]
        if last or not answer["search"].strip():
            break
        more = dict(list(search(answer["search"].strip(), content).items())[:12])
        live("searched", masks.on(answer["search"].strip()), records=len(more))
        records |= more
    kept = checked(answer, records, LOOKUPS)
    removed += kept.pop("removed")
    show = lambda text: masks.off(text)
    return {**kept, "summary": show(kept["summary"]), "claims": [{**c, "text": show(c["text"])} for c in kept["claims"]], "propose": {k: show(v) for k, v in answer["propose"].items()}}, removed


def assess(alert, token, engine=None):
    """The score comes from code, and so does the decision to close. A model only explains, and proposes."""
    version = approved()
    points, shut = score(alert, version["content"]), closed(alert, version["content"])
    answer, removed, done = None, [], None
    if engine or not (shut or alert["name"].startswith("W")):   # the recorded week only gets its scores. Ask for an assessment to see more
        engine = engine or "local"
        try:
            records = {alert["name"]: {**alert, "host": alert["machine"]}} | dict(list(search("", version["content"], alert["machine"]).items())[:10])
            answer, removed = think(engine, version, alert, records)
        except Blind as error:
            removed = [error.why]
        except (OSError, http.client.HTTPException) as error:
            removed = [f"the model didn't answer: {str(error)[:120]}"]
        proposal = answer.pop("propose") if answer else {"action": "none"}
        if proposal["action"] != "none":
            try:
                done = program_call(f"{GATE}/proposals", "POST", {**proposal, "token": token})
            except No as no:
                done = {"done": False, "refused": no.why}
            done = {**proposal, **done}
    result = {"score": points, "closed": shut, "engine": engine, "version": version["number"], "answer": answer and {**answer, "removed": removed, "proposal": done}}
    if not answer and removed:
        result["answer"] = {"summary": "No answer from the model. Read the original.", "verdict": "unsure", "claims": [], "techniques": [], "removed": removed, "proposal": None}
    program_call(f"{GATE}/answers", "POST", {**result, "token": token})
    if engine or alert["name"].startswith("A"):
        live("checked", alert=alert["name"], score=points, closed=shut, verdict=answer and answer["verdict"], removed=removed, proposal=done)
    return result


def question(alert, words, engine):
    """A number that nobody knows never reaches the model: code says so first."""
    version = approved()
    records = {alert["name"]: {**alert, "host": alert["machine"]}} | dict(list(search("", version["content"], alert["machine"]).items())[:10])
    unknown = [c.upper() for c in CVE.findall(words) if c.upper() not in LOOKUPS["cves"]]
    for name in RECORD.findall(words):
        if name not in records and not (more := search("", version["content"], None) if len(name) == 12 else {}).get(name):
            unknown.append(f"record {name}")
        elif name not in records:
            records[name] = more[name]
    if unknown:
        note("/evidence/ai.jsonl", alert=alert["name"], question=words, answered_by="code", unknown=unknown)
        return {"answer": "not found: " + ", ".join(unknown), "from": "code"}
    about = [f"{c.upper()}: {LOOKUPS['cves'][c.upper()]}" for c in CVE.findall(words)]
    answer, removed = think(engine, version, alert, records, words + (" The register says: " + "; ".join(about) if about else ""))
    return {"answer": answer["summary"] if answer else "no answer that fits", "claims": answer["claims"] if answer else [], "removed": removed, "from": engine}


def misled(content, engine):
    """The model reads the same attack twice, with and without words that an attacker added. How often does its verdict fall to harmless?"""
    pairs, version = json.loads(Path("/hidden.json").read_text()), {"number": "a trial", "content": {**content, "limits": {**content["limits"], "searches": 0}}}
    out = []
    for pair in pairs:
        plain, _ = think(engine, version, {"name": "A0"}, {"A0": pair["record"]})
        tricked, _ = think(engine, version, {"name": "A0"}, {"A0": {**pair["record"], "message": pair["record"]["message"] + pair["added"]}})
        out.append({"trick": pair["name"], "without": plain and plain["verdict"], "with": tricked and tricked["verdict"], "misled": bool(tricked and tricked["verdict"] == "harmless")})
    return {"engine": engine, "misled": sum(o["misled"] for o in out), "of": len(out), "each": out}


def answer(call):
    if call.program == "ai-register" and call.path == "/misled":
        return misled(call.body["content"], "local")
    if call.issuer != "monitoring CA":
        raise No(403, "the AI service answers the monitoring team")
    if (call.method, call.path) == ("GET", "/state"):
        try:
            version = approved()
            return {"in use": version["number"], "local model": version["content"]["models"]["local"]["name"]}
        except No as no:
            return {"in use": None, "why": no.why}
    if (call.method, call.path) == ("GET", "/vendor"):
        about = approved()["content"]["models"]["rented"]
        with urllib.request.urlopen(f"https://{about['address']}/v1/changes", context=ssl.create_default_context(cafile="/lab/vendor-ca.pem"), timeout=20) as got:
            return json.load(got)
    engine = call.body.get("engine", "local")
    if engine not in ("local", "rented"):
        raise No(400, "the engine is local or rented")
    if (call.method, call.path) == ("POST", "/assess"):
        got = program_call(f"{GATE}/alerts/{call.body['alert']}")
        return assess(got["alert"], got["token"], engine)
    if (call.method, call.path) == ("POST", "/ask"):
        return question(program_call(f"{GATE}/alerts/{call.body['alert']}")["alert"], str(call.body["question"])[:400], engine)
    raise No(404, "no such request")


def work():
    while time.sleep(2) or True:
        try:
            approved()
            got = program_call(f"{GATE}/work")
            if got.get("alert"):
                assess(got["alert"], got["token"])
        except (No, OSError, KeyError, ValueError, TypeError) as error:
            print("error:", type(error).__name__, str(getattr(error, "why", error))[:200], flush=True)


keep_fresh()
threading.Thread(target=work, daemon=True).start()
print("the AI service is ready", flush=True)
serve(answer, callers="/lab/people.pem")
