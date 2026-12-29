"""
Signs and publishes what the build service made. It stands apart from the builds, so no step of a build can reach the key or the registry. For each
good run on the main branch it takes the archive, lists its parts, writes down how it was made, and signs all three with a key that stays in the key service.
"""

import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import threading
import time
from pathlib import Path

from common import API, CODE, KEYS, Caller, Refused, fresh, plain

BUILDER, OTHERS = "spiffe://osa.test/builder", {"releases"}   # the repository of the approvals has no program in it
WORKFLOW = ".gitea/workflows/release.yml"
LOG, signed = Path("/evidence/signer.jsonl"), set()


def note(**what):
    with LOG.open("a") as log:
        log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **what}) + "\n")


def token():
    return me.ask(f"{KEYS}workloads/auth/cert/login", "POST", {"name": "release-signer"})["auth"]["client_token"]


def tool(*args, **more):
    got = subprocess.run(args, capture_output=True, text=True, timeout=60, **more)
    if got.returncode:
        raise RuntimeError(plain(got.stderr)[-200:])
    return got.stdout


def sign(program, run):
    """The code server says which commit, workflow and branch a run belongs to. What the build says about itself isn't used."""
    version, commit = f"1.{run['run_number']}", run["head_sha"]
    base, repo = f"{CODE}api/packages/shop/generic/{program}/{version}/", f"shop/{program}"
    files = me.ask(f"{API}repos/{repo}/actions/runs/{run['id']}/artifacts")["artifacts"]
    archive = me.send(f"{API}repos/{repo}/actions/artifacts/{next(f['id'] for f in files if f['name'] == 'release.tar.gz')}/zip")
    digest = hashlib.sha256(archive).hexdigest()
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        (folder / "release.tar.gz").write_bytes(archive)
        with tarfile.open(folder / "release.tar.gz") as tar:
            tar.extractall(folder / "content", filter="data")
        tool("trivy", "rootfs", "--quiet", "--offline-scan", "--skip-db-update", "--skip-version-check", "--format", "cyclonedx", "--output", str(folder / "sbom.json"), str(folder / "content"), env={**os.environ, "HOME": "/tmp"})
        (folder / "provenance.json").write_text(json.dumps({
            "buildDefinition": {"buildType": "https://osa.test/gitea-run/v1", "externalParameters": {"repository": repo, "ref": "refs/heads/main", "workflow": WORKFLOW},
                                "resolvedDependencies": [{"uri": f"git+{CODE}{repo}", "digest": {"gitCommit": commit}}]},
            "runDetails": {"builder": {"id": BUILDER}, "metadata": {"invocationId": str(run["id"]), "startedOn": run["started_at"], "finishedOn": run["completed_at"]}}}))
        env = {**os.environ, "HOME": "/tmp", "VAULT_ADDR": KEYS.removesuffix("/v1/"), "VAULT_CACERT": "/lab/ca.pem", "VAULT_NAMESPACE": "workloads", "VAULT_TOKEN": token()}
        for kind, what in (("provenance", "slsaprovenance1"), ("sbom", "cyclonedx")):
            tool("cosign", "attest-blob", "--yes", "--key", "hashivault://release", "--use-signing-config=false", "--tlog-upload=false", "--predicate", str(folder / f"{kind}.json"), "--type", what,
                 "--bundle", str(folder / f"{kind}.sig.json"), str(folder / "release.tar.gz"), env=env)
        if has(program, version, "release.tar.gz"):  # left by a signer that was stopped halfway
            me.send(base.rstrip("/"), "DELETE")
        for file in ("release.tar.gz", "sbom.json", "sbom.sig.json", "provenance.sig.json"):
            me.put(base + file, (folder / file).read_bytes())
    note(program=program, release=version, commit=commit, sha256=digest, run=run["id"])
    print(f"signed release {version} of {program} from commit {commit[:10]}", flush=True)


def work():
    done = {(n, v) for n, v in me.packages("shop") if (n, v) in signed or has(n, v, "provenance.sig.json")}
    signed.update(done)
    for program in sorted({r["name"] for r in me.ask(f"{API}orgs/shop/repos?limit=50")} - OTHERS):
        for run in me.ask(f"{API}repos/shop/{program}/actions/runs?status=success&branch=main&limit=20")["workflow_runs"]:
            if (program, f"1.{run['run_number']}") not in done and run["event"] == "push" and run["path"].split("@")[0].endswith("release.yml"):
                sign(program, run)


def has(program, version, file):
    try:
        me.send(f"{CODE}api/packages/shop/generic/{program}/{version}/{file}", "HEAD")
        return True
    except Refused:
        return False


if __name__ == "__main__":
    me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
    next(renew := fresh())
    threading.Thread(target=lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], daemon=True).start()
    print("the signer is ready", flush=True)
    while True:
        try:
            work()
        except (Refused, OSError, RuntimeError, KeyError, StopIteration) as error:
            print("waiting:", type(error).__name__, plain(error)[:200], flush=True)
        time.sleep(3)
