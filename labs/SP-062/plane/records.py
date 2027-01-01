"""The records of who used which data, and fingerprints of the data itself."""

import hashlib
import json
import re
import secrets
import time
from pathlib import Path

from bucket import Archive
from common import No, note, stamp


def prints(text):
    """A fingerprint of each place in a text that could be a record: two words and three numbers. Capitals, signs and new lines between them don't count."""
    parts = re.findall(r"[a-z]+|\d+", text.lower())
    return [hashlib.sha256(" ".join(parts[i:i + 5]).encode()).hexdigest()[:16] for i in range(len(parts) - 4)]


class Records:
    """Each use of the data becomes a line here, and a file in a store where nobody can change or delete it. Without the line there is no use."""

    def __init__(self, name, sealed=False):
        """With `sealed` the store gets a fingerprint of the line alone. Whoever looks after the store may be the person it's about."""
        self.file, self.store, self.sealed = f"/evidence/{name}.jsonl", Archive("writer", Path("/keys/store.key").read_text().strip()), sealed

    def line(self, who, act, **what):
        text = {"time": stamp(), "who": who, "act": act, **what}
        place, sent = who, text
        if self.sealed:
            text["salt"] = secrets.token_hex(8)
            place, sent = "sealed", {"time": text["time"], "sha256": hashlib.sha256(json.dumps(text, sort_keys=True).encode()).hexdigest()}
        code, said, _ = self.store.call("PUT", f"/activity/{place}/{time.time_ns()}.json", body=json.dumps(sent).encode())
        if code != 200:
            raise No(503, f"the store of the records doesn't take this line, so nothing happens: {code}")
        note(self.file, **text)
        return text
