"""
What the programs of this lab share: the approved settings that each of them follows, the check of a grant, and the record that each sends to a store of its own.

A grant opens one application, for one person on one computer, for a few minutes. Three kinds exist:
  grant       signed by the decision point
  extension   signed by the gateway's second key in an outage, around a grant of the decision point's. It adds an hour at the most
  emergency   signed by the same second key, for the few applications on the emergency list
"""

import json
import queue
import subprocess
import threading
import time
from pathlib import Path

from common import No, keep, note, program_call, stamp
from keycloak import public, unpacked
from tokens import fits

DECIDES, LOGBOOK = "https://decision-point.osa.test:8443", "https://decision-log.osa.test:8443/records"
COMPLIANCE = "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"
REPORT = "https://osa.test/events/device-report"
HOUR, SECOND_KEY = 3600, Path("/lab/emergency.pub")


def new_key(file):
    """A key on P-384, made where it is used."""
    if not Path(file).exists():
        subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(file)], check=True, capture_output=True)
        Path(file).chmod(0o600)
    return public(subprocess.run(["openssl", "ec", "-in", str(file), "-pubout"], check=True, capture_output=True, text=True).stdout)


def parts(token):
    try:
        head, claims, seal = token.split(".")
        kind, said, raw = json.loads(unpacked(head)), json.loads(unpacked(claims)), unpacked(seal)
    except (ValueError, AttributeError, TypeError):
        raise No(403, "that isn't a signed statement") from None
    if not isinstance(kind, dict) or not isinstance(said, dict) or kind.get("alg") != "ES384" or len(raw) != 96:
        raise No(403, "that isn't a statement signed with ES384")
    return kind, said, f"{head}.{claims}", raw


def sealed(token, kind, keys):
    """The claims of a statement of this kind, signed with one of these keys."""
    head, said, text, raw = parts(token)
    if head.get("typ") != kind:
        raise No(403, "that is a statement of another kind")
    if not any(fits(text, raw, k["x"], k["y"]) for k in keys if k["kid"] == head.get("kid")):
        raise No(403, "nobody whom we trust signed this statement")
    return said


class Settings:
    """What the decision point tells the others: its keys, the computers given up for lost, and the emergency list. A copy stays here for an outage."""

    def __init__(self, path="/state/settings.json"):
        self.path, self.now = Path(path), {"keys": [], "lost": [], "emergency": {"accounts": [], "applications": [], "devices": [], "seconds": 0}, "policy": None}
        if self.path.exists():
            self.now = json.loads(self.path.read_text())
        self.at = 0

    def follow(self, every=3):
        threading.Thread(target=self.rounds, args=(every,), daemon=True).start()
        while not self.now["keys"]:
            time.sleep(0.5)

    def rounds(self, every):
        while True:
            try:
                got = program_call(f"{DECIDES}/settings")
                if got != self.now:
                    self.now = got
                    keep(self.path, got)
                self.at = time.time()
            except (OSError, No, ValueError) as error:   # an outage. The copy goes on
                print("the decision point doesn't answer:", type(error).__name__, flush=True)
            time.sleep(every)

    def granted(self, token, app, action, late=0):
        """A grant of the decision point's. `late` is for one that somebody made longer."""
        said = sealed(token, "grant+jwt", self.now["keys"])
        if said["iss"] != DECIDES or said["aud"] != app:
            raise No(403, f"this grant is for {said['aud']}")
        if said["action"] != action:
            raise No(403, f"this grant is to {said['action']}")
        if not said["iat"] - 10 <= time.time() < said["exp"] + late:
            raise No(403, "this grant has run out")
        return said

    def good(self, token, app, action):
        """The claims of a grant that opens this application for this action, now. Anything else is refused, with the reason."""
        kind = parts(token)[0].get("typ")
        if kind == "grant+jwt":
            return self.granted(token, app, action)
        said = sealed(token, kind if kind in ("extension+jwt", "emergency+jwt") else "grant+jwt", [{**public(SECOND_KEY.read_text()), "kid": "second"}])
        if not said["iat"] - 10 <= time.time() < said["exp"]:
            raise No(403, "this grant has run out")
        if kind == "extension+jwt":
            return {**self.granted(said["grant"], app, action, late=HOUR), "extended by": said["by"]}
        way = self.now["emergency"]
        if said["aud"] != app or app not in way["applications"] or said["sub"] not in way["accounts"]:
            raise No(403, "the emergency way doesn't lead here")
        if said["exp"] - said["iat"] > way["seconds"]:
            raise No(403, "this grant is longer than the policy allows")
        return said


class Tell:
    """Sends records to the store in the security zone, in order. They wait here while the store doesn't answer, and work goes on.

    The store takes a million bytes at once. So a long text is cut, and a batch ends at half of that. A batch that the store refuses would hold up every later record."""

    def __init__(self, file):
        self.file, self.waiting = file, queue.Queue(20000)
        threading.Thread(target=self.rounds, daemon=True).start()
        threading.Thread(target=self.alive, daemon=True).start()

    def __call__(self, **what):
        what = {k: v[:500] if isinstance(v, str) else v for k, v in what.items()}
        note(self.file, **what)
        try:
            self.waiting.put_nowait({"time": stamp(), **what})
        except queue.Full:
            print("records are lost: the store has been away for too long", flush=True)

    def alive(self):   # a source that says nothing looks the same as one that somebody stopped, so each says that it's there
        while True:
            self.waiting.put({"time": stamp(), "event": "alive"})
            time.sleep(15)

    def rounds(self):
        while True:
            batch, size = [self.waiting.get()], 0
            while len(batch) < 200 and size < 500_000 and not self.waiting.empty():
                batch.append(self.waiting.get())
                size += len(json.dumps(batch[-1]))
            while True:
                try:
                    program_call(LOGBOOK, "POST", {"records": batch})
                    break
                except (OSError, No, ValueError) as error:
                    print("the store of records doesn't answer:", type(error).__name__, flush=True)
                    time.sleep(3)
