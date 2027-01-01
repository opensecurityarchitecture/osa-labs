"""Sets up the store for the earlier copies once: seven days that nobody can shorten, and an account that can add a copy and read one, and can't delete one."""

import json
import sys
import time

sys.path.insert(0, "/")
from bucket import Archive  # noqa: E402

keeper = Archive("keeper", json.load(open("/accounts.json"))["keeper"])
for _ in range(60):
    try:
        if keeper.call("GET", "/")[0] == 200:
            break
    except OSError:
        pass
    time.sleep(0.5)
else:
    sys.exit("the store doesn't answer: docker logs osa-sp-074-copy-vault-1")
NS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
HERE = f"<CreateBucketConfiguration {NS}><LocationConstraint>lab</LocationConstraint></CreateBucketConfiguration>".encode()
LOCK = f"<ObjectLockConfiguration {NS}><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>7</Days></DefaultRetention></Rule></ObjectLockConfiguration>".encode()
RULES = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"AWS": ["writer"]}, "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"], "Resource": ["arn:aws:s3:::bookings", "arn:aws:s3:::bookings/*"]}]}
keeper.call("PUT", "/bookings", body=HERE, headers={"x-amz-bucket-object-lock-enabled": "true"})
for what, body in (("object-lock", LOCK), ("policy", json.dumps(RULES).encode())):
    code, text, _ = keeper.call("PUT", "/bookings", {what: ""}, body)
    if code not in (200, 204):
        sys.exit(f"{what}: {code} {text[:200]}")
print("the earlier copies are locked for seven days")
