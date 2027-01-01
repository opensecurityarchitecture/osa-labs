"""Two small services that stand at each site: the second check at sign-in (8444), and the count of wrong passwords (8445). The first one refuses when it fails, the second lets work go on."""

import base64
import hashlib
import hmac
import struct
import threading
import time
from pathlib import Path

from common import No, load
from sites import serve

wrong, seen = {}, {}


def code(secret, step):
    """RFC 6238, as an authenticator app does it."""
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def second(ask):
    if not (ask.program or "").startswith("booking-"):
        raise No(403, "for the booking service only")
    secret, now = load(Path("/codes/codes.json"), {}).get(ask.body["name"]), int(time.time() // 30)
    return {"good": bool(secret) and any(hmac.compare_digest(code(secret, now + d), str(ask.body["code"])) for d in (-1, 0, 1))}


def count(ask):
    if not (ask.program or "").startswith("booking-"):
        raise No(403, "for the booking service only")
    name, now = ask.body["name"], time.time()
    recent = [t for t in wrong.get(name, []) if now - t < 300]
    if ask.path == "/wrong":
        recent.append(now)
    wrong[name] = recent
    return {"wrong": len(recent), "over": len(recent) >= int(ask.body.get("limit", 10**6))}


if __name__ == "__main__":
    threading.Thread(target=serve, args=(second,), kwargs={"port": 8444}, daemon=True).start()
    print("the second check and the count are ready", flush=True)
    serve(count, port=8445)
