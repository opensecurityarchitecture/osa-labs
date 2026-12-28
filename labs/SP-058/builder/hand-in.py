#!/usr/bin/env python3
"""
Attaches a file to the run that this build belongs to. A build can write nowhere else, and the signer takes the file from there.
The code server gives each job a token for this. These are the three calls that GitHub's upload-artifact makes.
"""

import base64
import hashlib
import json
import os
import ssl
import sys
import urllib.parse
import urllib.request

path = sys.argv[1]
name, data = os.path.basename(path), open(path, "rb").read()
token, server = os.environ["ACTIONS_RUNTIME_TOKEN"], os.environ["ACTIONS_RESULTS_URL"].rstrip("/")
claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==="))
run, job = next(scope for scope in claims["scp"].split() if scope.startswith("Actions.Results:")).split(":")[1:3]
whose = {"workflow_run_backend_id": run, "workflow_job_run_backend_id": job, "name": name}


def send(url, method, body, kind):
    request = urllib.request.Request(url, method=method, data=body, headers={"Authorization": f"Bearer {token}", "Content-Type": kind})
    with urllib.request.urlopen(request, context=ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt"), timeout=30) as answer:
        return json.loads(answer.read() or b"{}")


def call(what, **more):
    return send(f"{server}/twirp/github.actions.results.api.v1.ArtifactService/{what}", "POST", json.dumps({**whose, **more}).encode(), "application/json")


place = urllib.parse.urlsplit(call("CreateArtifact", version=4, mime_type="application/gzip")["signedUploadUrl"])
send(f"{server}{place.path}?{place.query}&comp=block", "PUT", data, "application/octet-stream")  # the address names the door for people, and builds have their own
call("FinalizeArtifact", size=str(len(data)), hash="sha256:" + hashlib.sha256(data).hexdigest())
print(f"handed in {name}, sha256 {hashlib.sha256(data).hexdigest()}")
