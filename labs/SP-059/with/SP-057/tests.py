#!/usr/bin/env python3
"""What only the two labs together can show: SP-059's cluster with its database key in SP-057's key service. Run it with: lab test"""

import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parents[3]
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish_pair, guarded, record  # noqa: E402

KEYS, NODE = "osa-keys-keys-1", "osa-control-plane"
SECRET = ("-n", "team-records", "get", "secret", "db-password", "-o", "jsonpath={.data}", "--request-timeout=8s")


def run(*args, stdin=None, timeout=60):
    try:
        out = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def on_the_machine(*path, body=None):
    """Asks the key service as the cluster's own machine does, with its certificate."""
    c = "/etc/osa-lab/kms"
    curl = ["docker", "exec", "-i", NODE, "curl", "-s", "-m", "8", "--cacert", f"{c}/ca.pem", "--cert", f"{c}/cluster.pem", "--key", f"{c}/cluster-key.pem"]
    token = json.loads(run(*curl, "-d", '{"name": "cluster"}', "https://keys.osa.test:8200/v1/auth/cert/login"))["auth"]["client_token"]
    ask = "\n".join([f'header = "X-Vault-Token: {token}"', *([f"data = {json.dumps(json.dumps(body))}"] if body else [])])
    return run(*curl, "-K", "-", f"https://keys.osa.test:8200/v1/{'/'.join(path)}", stdin=ask)


def readable():
    got = run("kubectl", *SECRET)
    return got.startswith("{"), "a secret" if got.startswith("{") else got


def until(check, seconds):
    end = time.time() + seconds
    while not (got := check()) and time.time() < end:
        time.sleep(1)
    return got


def restart_api():
    run("docker", "exec", NODE, "sh", "-c", "crictl stop $(crictl ps -q --name kube-apiserver)")
    until(lambda: "ok" == run("kubectl", "get", "--raw", "/healthz", "--request-timeout=2s"), 40)


def key_stays():
    plain = base64.b64encode(b"a key for the database").decode()
    wrapped = on_the_machine("transit", "encrypt", "cluster", body={"plaintext": plain})
    taken = on_the_machine("transit", "export", "encryption-key", "cluster")
    record("The key stays in the key service", "the cluster's machine can use the key and can't read it", "permission denied" in taken, taken, "vault:v1:" in wrapped)
    other = on_the_machine("signing", "keys?list=true")
    record("The key stays in the key service", "nor can it reach the identity service's signing keys", "permission denied" in other, other, "vault:v1:" in wrapped)
    files = run("docker", "exec", NODE, "cat", "/etc/osa-lab/encryption.yaml")
    record("The key stays in the key service", "the machine's settings hold no key for the database", "kms:" in files and "secret:" not in files, files[-120:])


def recorded():
    log = LAB / "evidence/keys/audit.log"
    size = log.stat().st_size
    restart_api()
    works, got = readable()

    def seen():
        with open(log) as lines:
            lines.seek(size)
            return [e for e in map(json.loads, filter(None, lines)) if e.get("request", {}).get("path") == "transit/decrypt/cluster" and e["type"] == "response"]
    calls = until(seen, 20)
    record("The key service records its use", "each time the cluster starts, the key service writes down that it unwrapped the key", works and calls, f"{len(calls or [])} calls, {got}")


def outage():
    step = "The key service goes down"
    run("docker", "stop", "-t", "2", KEYS)
    try:
        works, got = readable()
        record(step, "a cluster that is running carries on", works, got)
        page = run("kubectl", "-n", "team-shop", "exec", "deploy/web", "-c", "app", "--", "true")
        record(step, "and so do the services in it", page == "", page)
        restart_api()
        works, got = readable()
        record(step, "after its next restart the cluster can read no secret", not works, got)
        run("docker", "start", KEYS)
        until(lambda: "running" == run("docker", "inspect", "-f", "{{.State.Status}}", KEYS), 10)
        works, got = readable()
        record(step, "a key service that has started and isn't open yet changes nothing", not works, got)
    finally:
        run("docker", "start", KEYS)
        opened = run("bash", str(TOP / "services/keys/up.sh"), timeout=90)
    begun = time.time()
    works = until(lambda: readable()[0], 60)
    record(step, "when two custodians have opened it, the cluster reads its secrets again", works and "two custodians opened" in opened, f"after {time.time() - begun:.0f} s, {opened[-100:]}")


if __name__ == "__main__":
    os.environ.setdefault("KUBECONFIG", str(LAB / "kubeconfig"))
    start = time.time()
    for test in (key_stays, recorded, outage):
        guarded(test)
    sys.exit(finish_pair(HERE, start))
