"""Sets up the store of the records once: a year that nobody can shorten, an account that can only add, one that can only read, and one that can put a record on hold. A year is seven days here."""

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
    sys.exit("the store doesn't answer: docker logs osa-sp-062-records-1")
NS, B = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"', "arn:aws:s3:::activity"
HERE = f"<CreateBucketConfiguration {NS}><LocationConstraint>lab</LocationConstraint></CreateBucketConfiguration>".encode()
LOCK = f"<ObjectLockConfiguration {NS}><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>7</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
rule = lambda who, *acts: {"Effect": "Allow", "Principal": {"AWS": [who]}, "Action": [f"s3:{a}" for a in acts], "Resource": [B, f"{B}/*"] if "ListBucket" in acts else [f"{B}/*"]}
RULES = {"Version": "2012-10-17", "Statement": [rule("writer", "PutObject"), rule("reader", "GetObject", "GetObjectVersion", "ListBucket", "ListBucketVersions"), rule("holder", "PutObjectLegalHold", "GetObjectLegalHold", "ListBucket", "ListBucketVersions")]}
if keeper.call("GET", "/activity", {"object-lock": ""})[0] == 200:
    sys.exit(0)   # done before
keeper.call("PUT", "/activity", body=HERE, headers={"x-amz-bucket-object-lock-enabled": "true"})
for what, body in (("object-lock", LOCK.encode()), ("policy", json.dumps(RULES).encode())):
    code, text, _ = keeper.call("PUT", "/activity", {what: ""}, body)
    if code not in (200, 204):
        sys.exit(f"{what}: {code} {text[:200]}")
print("the records are locked")
