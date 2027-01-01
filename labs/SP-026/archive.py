"""Sets up the store for the card log once: twelve months that nobody can shorten, an account that writes and one that reads, and a record from eleven months ago."""

import json
import sys
import time

sys.path.insert(0, "/")
from bucket import Archive  # noqa: E402

keys = json.load(open("/keys/accounts.json"))
keeper = Archive("keeper", keys["keeper"])
for _ in range(60):
    try:
        if keeper.call("GET", "/")[0] == 200:
            break
    except OSError:
        pass
    time.sleep(0.5)
else:
    sys.exit("the store doesn't answer: docker logs osa-sp-026-card-archive-1")
NS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
HERE = f"<CreateBucketConfiguration {NS}><LocationConstraint>lab</LocationConstraint></CreateBucketConfiguration>".encode()
LOCK = f"<ObjectLockConfiguration {NS}><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>365</Days></DefaultRetention></Rule></ObjectLockConfiguration>".encode()
RULES = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"AWS": ["writer"]}, "Action": ["s3:PutObject"], "Resource": ["arn:aws:s3:::card-log/*"]},
    {"Effect": "Allow", "Principal": {"AWS": ["reader"]}, "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": ["arn:aws:s3:::card-log", "arn:aws:s3:::card-log/*"]}]}
made = keeper.call("PUT", "/card-log", body=HERE, headers={"x-amz-bucket-object-lock-enabled": "true"})[0]
for what, body in (("object-lock", LOCK), ("policy", json.dumps(RULES).encode())):
    code, text, _ = keeper.call("PUT", "/card-log", {what: ""}, body)
    if code not in (200, 204):
        sys.exit(f"{what}: {code} {text[:200]}")
if made == 200:   # the lab is new, so the old record is one that we date ourselves
    then = time.gmtime(time.time() - 335 * 24 * 3600)
    record = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", then), "what": "payment", "payment": "PAY-0", "for": "an example from eleven months ago", "sender": "set-up of the lab"}
    keeper.call("PUT", f"/card-log/{time.strftime('%Y/%m/%d/%H%M%S', then)}-0.jsonl", body=(json.dumps(record) + "\n").encode())
print("the card log keeps every record for twelve months")
