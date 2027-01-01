"""Sets up the archive once: a bucket whose records nobody can delete for twelve months, a copy for tests, and an account for each use."""

import json
import subprocess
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
        time.sleep(0.5)
else:
    sys.exit("the archive doesn't answer: docker logs osa-sp-031-archive-1")
HERE = b'<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>lab</LocationConstraint></CreateBucketConfiguration>'
LOCK = b'<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>365</Days></DefaultRetention></Rule></ObjectLockConfiguration>'
MAY = {"logs": {"collector": ["s3:PutObject"], "reader": ["s3:GetObject", "s3:ListBucket"], "hunter": ["s3:GetObject", "s3:ListBucket"]}, "copy": {"hunter": ["s3:GetObject", "s3:ListBucket"]}}
for bucket, may in MAY.items():
    lock = {"x-amz-bucket-object-lock-enabled": "true"} if bucket == "logs" else {}
    code, text, _ = keeper.call("PUT", f"/{bucket}", body=HERE, headers=lock)
    if code not in (200, 409):
        sys.exit(f"{bucket}: {code} {text[:200]}")
    if lock and (got := keeper.call("PUT", f"/{bucket}", {"object-lock": ""}, LOCK))[0] != 200:
        sys.exit(f"no lock: {got[0]} {got[1][:200]}")
    code, text, _ = keeper.call("GET", f"/{bucket}", {"policy": ""})
    others = [s for s in json.loads(text)["Statement"] if not set(s["Principal"]["AWS"]) & set(may)] if code == 200 else []   # what another lab's setup allowed stays, or that lab's program goes blind
    policy = {"Version": "2012-10-17", "Statement": others + [{"Effect": "Allow", "Principal": {"AWS": [who]}, "Action": what, "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"] if "s3:ListBucket" in what else [f"arn:aws:s3:::{bucket}/*"]} for who, what in may.items()]}
    if (got := keeper.call("PUT", f"/{bucket}", {"policy": ""}, json.dumps(policy).encode()))[0] not in (200, 204):
        sys.exit(f"no policy: {got[0]} {got[1][:300]}")
print("the archive keeps every record for twelve months")
