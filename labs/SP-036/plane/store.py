"""Sets up the evidence store once: seven days that nobody can shorten, an account that can only add an item, and one that can only read."""

import json
import sys
import time

from bucket import Archive

keeper = Archive("keeper", json.load(open("/accounts.json"))["keeper"])
for _ in range(60):
    try:
        if keeper.call("GET", "/")[0] == 200:
            break
    except OSError:
        pass
    time.sleep(0.5)
else:
    sys.exit("the store doesn't answer: docker logs osa-sp-036-evidence-1")
NS, B = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"', "arn:aws:s3:::evidence"
HERE = f"<CreateBucketConfiguration {NS}><LocationConstraint>lab</LocationConstraint></CreateBucketConfiguration>".encode()
LOCK = f"<ObjectLockConfiguration {NS}><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>7</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
RULES = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["collector"]}, "Action": ["s3:PutObject"], "Resource": [f"{B}/*"]},
                                                {"Effect": "Allow", "Principal": {"AWS": ["analyst"]}, "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": [B, f"{B}/*"]}]}
if keeper.call("GET", "/evidence", {"object-lock": ""})[0] == 200:
    sys.exit(0)   # done before
keeper.call("PUT", "/evidence", body=HERE, headers={"x-amz-bucket-object-lock-enabled": "true"})
for what, body in (("object-lock", LOCK.encode()), ("policy", json.dumps(RULES).encode())):
    code, text, _ = keeper.call("PUT", "/evidence", {what: ""}, body)
    if code not in (200, 204):
        sys.exit(f"{what}: {code} {text[:200]}")
print("the evidence is locked for seven days")
