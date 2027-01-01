"""
The vault's own program. It opens every connection itself: to the backup server to fetch new files, and to the clean room to send copies there. Nothing outside the vault can call it.

A file of the repository is named after the sum of its content. So the vault can check each one without the key, and it never takes a second version of a name.
The time that counts is the one at which a file arrived here. Whoever holds the backup server can write any time into a snapshot.
"""

import hashlib
import os
import re
import threading
import time
from pathlib import Path

from common import No, keep, load, note, stamp
from recovery import alert, call, fetch, serve
from bucket import Archive

SOURCE, ROOM, KEYS = "https://backup-server.osa.test:8443", "https://rebuild.osa.test:8443", "https://vault-keys.osa.test:8200/v1"
store, turn = Archive("writer", os.environ["WRITER_KEY"]), threading.RLock()
arrived = load("/state/arrived.json", {})   # each file: when it came, its sum and its size
said, given = set(), {"parts": 0, "sealed": True}


def once(key, kind, says, **about):
    """One alert for one thing that is wrong, until it's right again."""
    if key not in said:
        said.add(key)
        alert(kind, says, **about)


def pull():
    """One round: read the list, fetch what is new, check it, lock it. The connection closes after each answer."""
    with turn:
        begun, new = time.time(), []
        try:
            there = call(f"{SOURCE}/files")
        except (No, OSError) as error:
            once("source", "no-source", f"the backup server doesn't answer: {str(error)[:100]}")
            return {"new": 0, "why": "the backup server doesn't answer"}
        said.discard("source")
        gone = sorted(set(arrived) - set(there))
        if not gone:   # right again, so the next deletion is an alert of its own
            said.difference_update([key for key in said if key.startswith("gone ")])
        if gone:
            once(f"gone {len(gone)}", "copies-deleted-at-the-source", f"{len(gone)} files that the vault holds are gone from the backup server. The vault keeps its own", files=gone[:5])
        for name, size in sorted(there.items(), key=lambda x: (x[0] != "config", x[0].startswith("snapshots"), x[0])):   # a snapshot comes last, when all it names is here
            if name in arrived and name != "config":
                if size != arrived[name]["size"]:
                    once(f"size {name}", "copy-changed-at-the-source", f"{name} has another size at the backup server. The vault keeps the one it has")
                continue
            data = fetch(f"{SOURCE}/file/{name}", timeout=120)
            digest = hashlib.sha256(data).hexdigest()
            if name == "config" and name in arrived:   # the one file without a sum in its name. It says which repository this is, so nothing is taken from another one
                if digest != arrived[name]["sum"]:
                    once("another repository", "another-repository", "the backup server has another repository now. The vault takes nothing from it")
                    return {"new": 0, "why": "the backup server has another repository"}
                continue
            if name != "config" and digest != name.rsplit("/", 1)[1]:
                once(f"wrong {name}", "copy-refused", f"{name} isn't what its name says, so the vault didn't take it")
                continue
            code, text, _ = store.call("PUT", f"/copies/{name}", body=data)
            if code != 200:
                raise OSError(f"the store answered {code} {text[:120]}")
            arrived[name] = {"at": stamp(), "sum": digest, "size": len(data)}
            new.append(name)
        if new:
            keep("/state/arrived.json", arrived)
            note("/state/transfers.jsonl", files=len(new), bytes=sum(arrived[n]["size"] for n in new), seconds=round(time.time() - begun, 1))
        return {"new": len(new), "snapshots": [n.split("/")[1][:8] for n in new if n.startswith("snapshots/")]}


def points():
    """Every point that the vault can go back to, by the time it arrived."""
    return [{"snapshot": n.split("/")[1][:8], "arrived": a["at"]} for n, a in sorted(arrived.items(), key=lambda x: x[1]["at"]) if n.startswith("snapshots/")]


def rounds():
    while True:
        plan = load("/settings/times.json", {"pull_seconds": 30, "late_minutes": 45})
        try:
            pull()
        except (No, OSError) as error:
            once("pull", "pull-failed", f"the vault couldn't take the copies: {str(error)[:160]}")
        else:
            said.discard("pull")
        last = max((a["at"] for n, a in arrived.items() if n.startswith("snapshots/")), default=None)
        if last and last < stamp(time.time() - plan["late_minutes"] * 60):
            once(f"late {last}", "backup-missed", f"no backup has arrived since {last}. One was due within {plan['late_minutes']} minutes")
        time.sleep(plan["pull_seconds"])


def watch_keys():
    """Each part that a keeper gives shows on the phones, and so does the opening."""
    while True:
        time.sleep(1)
        try:
            now = call(f"{KEYS}/sys/seal-status")
        except (No, OSError):
            continue
        if now["sealed"] and now["progress"] > given["parts"]:
            alert("vault-part-given", f"{now['progress']} of the {now['t']} parts that open the vault were given")
        if given["sealed"] and not now["sealed"]:
            alert("vault-opened", "two keepers opened the vault")
        if not given["sealed"] and now["sealed"]:
            alert("vault-closed", "the vault is closed")
        given.update(parts=now["progress"], sealed=now["sealed"])


def watch_store():
    """The store writes down each request. Whoever tries to delete a copy or to change its lock shows here, also when it's refused."""
    log, at = Path("/store-log/access.log"), None
    while True:
        time.sleep(1)
        if not log.exists():
            continue
        size = log.stat().st_size
        at = size if at is None or size < at else at
        with open(log) as text:
            text.seek(at)
            for line in text:
                hit = re.search(r" s3_(Delete\w+|PutObject(?:Retention|LegalHold|LockConfiguration)|PutBucket\w+|PutObjectAcl) ", line)
                if hit:
                    alert("vault-change-tried", f"somebody asked the store for {hit[1]}", answer=(re.search(r" (\d{3}) \S+ \S+ ", line[hit.end():]) or [None, "?"])[1])
            at = text.tell()


def key_service(path, body=None):
    """The vault's program can read the key of the copies, and close the vault. Both work only while two keepers hold it open."""
    if call(f"{KEYS}/sys/seal-status")["sealed"]:
        raise No(423, "the vault is closed. It takes two keepers to open it: vault open, once for each")
    token = call(f"{KEYS}/auth/cert/login", "POST", {})["auth"]["client_token"]
    return call(f"{KEYS}/{path}", "GET" if body is None else "PUT", body, headers={"X-Vault-Token": token})


def send(until, who):
    """Sends the clean room every file that had arrived by the chosen time, and nothing later. A snapshot that came afterwards, or that carries a false time, isn't among them."""
    secret = key_service("kv/copies")["data"]
    chosen = {n: a for n, a in arrived.items() if a["at"] <= until}
    if not any(n.startswith("snapshots/") for n in chosen):
        raise No(404, f"the vault holds no copy from before {until}")
    begun, run = time.time(), time.strftime("%m%d-%H%M%S", time.gmtime())
    call(f"{ROOM}/begin", "POST", {"run": run, "until": until, "by": who})
    for name, about in chosen.items():
        code, data, _ = store.call("GET", f"/copies/{name}")
        if code != 200 or hashlib.sha256(data).hexdigest() != about["sum"]:
            raise No(500, f"{name} in the store isn't what arrived: {code}")
        fetch(f"{ROOM}/file/{name}", "PUT", data, timeout=60)
    call(f"{ROOM}/opened", "POST", {"key": secret["key"], "ca": secret["ca"], "ca_key": secret["ca_key"]})
    last = max((n for n in chosen if n.startswith("snapshots/")), key=lambda n: chosen[n]["at"])
    note("/state/sent.jsonl", run=run, until=until, by=who, files=len(chosen))
    return {"run": run, "files": len(chosen), "newest copy": last.split("/")[1][:8], "it arrived": chosen[last]["at"], "seconds": round(time.time() - begun, 1)}


def answer(ask):
    if ask.person not in ("nia", "sol"):
        raise No(403, "the vault answers its two keepers")
    if ask.path == "/state":
        return {"copies": len(points()), "last": (points() or [None])[-1], "files": len(arrived), "parts given": given["parts"], "open": not given["sealed"]}
    if ask.path == "/points":
        return points()[-40:]
    if (ask.method, ask.path) == ("POST", "/pull"):
        return pull()
    if (ask.method, ask.path) == ("POST", "/send"):
        until = ask.body.get("until") or stamp()
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", until):
            raise No(400, "write the time as 2027-01-31T12:00:00Z")
        with turn:
            return send(until, ask.person)
    if (ask.method, ask.path) == ("POST", "/close"):
        key_service("sys/seal", {})
        return {"closed": True}
    raise No(404, "see: vault help")


if __name__ == "__main__":
    for work in (rounds, watch_keys, watch_store):
        threading.Thread(target=work, daemon=True).start()
    print("the vault is ready", flush=True)
    serve(answer)
