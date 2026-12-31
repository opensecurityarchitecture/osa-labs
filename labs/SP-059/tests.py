#!/usr/bin/env python3
"""Runs the tests that SP-059 names for its steps, on the lab cluster.

A test that expects a refusal has a control: the same probe where it should work. A refusal counts only when its control
passes, so a broken probe can't look like a strong defence.
"""
import concurrent.futures as cf
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

LAB = os.environ.get("LAB_HOME", os.path.expanduser("~/.osa-labs"))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, f"{HERE}/../../base")
from results import places  # noqa: E402
JOINED = os.path.isdir(f"{LAB}/control/kms")  # SP-057's key service holds the key of the cluster's database
os.environ["PATH"] = f"{LAB}/bin:" + os.environ["PATH"]
APP = "osa-registry:5000/lab/app:1.0"
UNSIGNED = "osa-registry:5000/lab/unsigned:1.0"
BORROWED = "osa-registry.localhost:5000/istio/proxyv2:ours"   # under Istio's name, with our signature
SMALL = "{requests: {cpu: 10m, memory: 16Mi}, limits: {cpu: 50m, memory: 32Mi}}"
STRICT = "{allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}"
OUT = []

# The pattern's steps, by their ids in SP-059, and what a full test of each still waits for.
STEPS = [
    ("build", "Build a hardened platform", ""), ("share", "Separate each team's workloads", ""), ("change", "Change an application", ""),
    ("ask", "Request the deployment", ""), ("admit", "Reject unsafe workloads", ""), ("keep", "Encrypt the cluster database", ""),
    ("place", "Place workloads by sensitivity", ""), ("call", "Admit outside requests", "Blocking an injection attack, which needs a web application firewall"),
    ("talk", "Call another service", ""), ("fetch", "Fetch a secret", "The exchange for a cloud role, and a token that expires"),
    ("watch", "Send events and alerts", ""), ("review", "Check the cluster's settings", ""), ("renew", "Upgrade and replace machines", ""),
    ("isolate", "Isolate the compromised workload", "A copy of memory and disk"), ("rebuild", "Rebuild the cluster from code", "Restoring a data volume from a backup"),
]

FETCH = """
import sys, urllib.request as u
try: print(u.urlopen(sys.argv[1], timeout=4).status)
except Exception as e: print(type(e).__name__, getattr(e, 'code', ''), e)
"""
# Only a real answer from the far end counts as open. In the mesh, the proxy beside the caller accepts every connection itself.
CONNECT = """
import sys, socket, ssl, struct
host, port, kind = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    s = socket.create_connection((host, port), 4); s.settimeout(4)
    if kind == 'tls':
        c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
        c.wrap_socket(s); print('open')
    elif kind == 'pg':
        s.sendall(struct.pack('!ii', 8, 80877103)); print('open' if s.recv(1) else 'closed, no answer')
    else:
        s.sendall(f'GET /healthz HTTP/1.1\\r\\nHost: {host}:{port}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
        r = s.recv(15).decode(errors='replace'); print('open' if ' 200' in r else 'closed, ' + (r or 'no answer'))
except Exception as e: print('closed,', type(e).__name__)
"""


def run(args, stdin=None, timeout=60):
    try:
        r = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def sh(line, stdin=None, timeout=60):
    return run(["bash", "-c", line], stdin, timeout)


def k(*args, stdin=None):
    return run(["kubectl", *args], stdin)


def record(step, what, ok, got, control=None):
    got = re.sub(r"\s+", " ", str(got))[:600]
    OUT.append({"step": step, "test": what, "pass": bool(ok) and control is not False, "control": control, "got": got})


def fetch(ns, who, url):
    return k("-n", ns, "exec", who, "--", "python", "-c", FETCH, url)


def connect(ns, who, host, port, kind="http"):
    return k("-n", ns, "exec", who, "--", "python", "-c", CONNECT, host, str(port), kind)


# Opens a connection, says so, waits, and then uses it: a session an attacker had open before the isolation.
HELD = """
import socket, sys, time
s = socket.create_connection((sys.argv[1], 8080), 5); print('opened', flush=True)
time.sleep(float(sys.argv[2])); s.settimeout(5)
try:
    s.sendall(f'GET /healthz HTTP/1.1\\r\\nHost: {sys.argv[1]}:8080\\r\\n\\r\\n'.encode()); r = s.recv(15)
    print('open' if b' 200' in r else 'cut')
except Exception: print('cut')
"""
DENY_ALL = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: isolate, namespace: team-shop}
spec: {podSelector: {matchLabels: {app: orders}}, policyTypes: [Ingress, Egress]}
"""


def pod(name, ns, image=APP, extra="", ctx=STRICT, limits=True, labels="{}"):
    lines = [
        "apiVersion: v1", "kind: Pod", f"metadata: {{name: {name}, namespace: {ns}, labels: {labels}}}", "spec:",
        "  automountServiceAccountToken: false",
        "  securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: {type: RuntimeDefault}}",
    ]
    if extra:
        lines.append("  " + extra)
    lines += ["  containers:", "    - name: c", f"      image: {image}", '      command: [sleep, "600"]', f"      securityContext: {ctx}"]
    if limits:
        lines.append(f"      resources: {SMALL}")
    return "\n".join(lines) + "\n"


def dry(text):
    return k("apply", "--dry-run=server", "-f", "-", stdin=text)


def address(machine):
    return run(["docker", "inspect", "-f", "{{.NetworkSettings.Networks.kind.IPAddress}}", machine])


def status(url, *args):
    return run(["curl", "-sk", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", *args, url])


def closed_control_plane():
    step = "Build a hardened platform"
    outside, node = sh("hostname -I").split()[0], address("osa-control-plane")

    def probe(host, port):
        return sh(f"timeout 4 bash -c '</dev/tcp/{host}/{port}' 2>/dev/null && echo open || echo closed")

    api, etcd, ssh = probe(outside, 6443), probe(outside, 2379), probe(outside, 22)
    record(step, "API server and etcd from the VM's network address", api == etcd == "closed", f"API {api}, etcd {etcd}", ssh == "open")
    api, etcd = connect("team-shop", "deploy/web", node, 6443, "tls"), connect("team-shop", "deploy/web", node, 2379, "tls")
    control = connect("team-shop", "deploy/web", "orders.team-shop.svc.cluster.local", 8080)
    record(step, "API server and etcd from a team's pod", "closed" in api and "closed" in etcd, f"API {api}, etcd {etcd}", control == "open")
    answer = sh(f"curl -sk -m 5 https://{node}:2379/version; echo code $?")
    record(step, "etcd without a client certificate, on the machines' own network", "etcdserver" not in answer, answer)
    page = status("https://127.0.0.1:6443/api/v1/namespaces/kube-public/configmaps/cluster-info")
    record(step, "anonymous call to the API server", page == "401", page, status("https://127.0.0.1:6443/livez") == "200")


def teams_apart():
    records = "http://records.team-records.svc.cluster.local:8080/healthz"
    bad = fetch("team-shop", "deploy/web", records)
    good = fetch("team-shop", "deploy/web", "http://orders.team-shop.svc.cluster.local:8080/healthz")
    record("Separate each team's workloads", "web calls the records team's service", "200" not in bad, bad, good == "200")
    ana = ["--as=ana", "--as-group=shop-developers"]
    secret = k(*ana, "-n", "team-records", "get", "secrets")
    own = k(*ana, "-n", "team-shop", "get", "pods", "--no-headers")
    record("Separate each team's workloads", "a shop developer reads the records team's secrets", "Forbidden" in secret, secret, "Running" in own)
    past = connect("team-shop", "deploy/orders", "db.team-records.svc.cluster.local", 5432, "pg")
    own = connect("team-records", "deploy/records", "db.team-records.svc.cluster.local", 5432, "pg")
    record("Call another service", "orders reaches past the records service to its database", "closed" in past, past, own == "open")
    listed = fetch("team-shop", "deploy/orders", records)
    record("Call another service", "a caller outside the network allow-list", "200" not in bad, bad, listed == "200")


def deploy_right():
    spec = json.loads(k("-n", "team-shop", "get", "deploy", "web", "-o", "json"))["spec"]

    def attempt(ns):
        body = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "probe", "namespace": ns}, "spec": spec}
        return k("--as=system:serviceaccount:team-shop:deployer", "apply", "--dry-run=server", "-f", "-", stdin=json.dumps(body))

    bad, good = attempt("team-records"), attempt("team-shop")
    record("Request the deployment", "the shop's deployer creates a workload in team-records", "forbidden" in bad.lower(), bad, "created" in good)


def unsigned(got):
    """Refused for its signature. A registry that can't be reached refuses too, and would prove nothing."""
    return ("signed-images" in got or "signature of our own" in got) and "failed to resolve" not in got


def unsafe_refused():
    step = "Reject unsafe workloads"
    control = "created" in dry(pod("probe-ok", "team-shop"))
    got = dry(pod("probe-priv", "team-shop", ctx="{privileged: true}"))
    record(step, "privileged pod", "violates PodSecurity" in got, got, control)
    got = dry(pod("probe-host", "team-shop", extra="volumes: [{name: h, hostPath: {path: /}}]"))
    record(step, "pod that mounts the machine's files", "violates PodSecurity" in got, got, control)
    got = dry(pod("probe-unsigned", "team-shop", image=UNSIGNED))
    record(step, "unsigned image", unsigned(got), got, control)
    got = dry(pod("probe-borrowed", "team-shop", image=BORROWED))
    record(step, "image under Istio's name without Istio's signature", unsigned(got), got, control)
    first = f"initContainers: [{{name: i, image: '{UNSIGNED}', securityContext: {STRICT}, resources: {SMALL}}}]"
    got = dry(pod("probe-init", "team-shop", extra=first))
    record(step, "unsigned image in a start-up container", unsigned(got), got, control)
    got = dry(pod("probe-nolimit", "team-shop", limits=False))
    record(step, "pod with no limits", "quota" in got, got, control)
    got = dry(pod("probe-default", "default", image=UNSIGNED))
    record(step, "unsigned image in the default namespace", unsigned(got), got, control)


def etcd_encrypted():
    pki = "/etc/kubernetes/pki/etcd"
    box = run(["docker", "exec", "osa-control-plane", "crictl", "ps", "-q", "--name", "etcd"]).split()[0]

    def raw(key):
        r = subprocess.run(["docker", "exec", "osa-control-plane", "crictl", "exec", box, "etcdctl", "--cacert", f"{pki}/ca.crt", "--cert", f"{pki}/server.crt",
                            "--key", f"{pki}/server.key", "get", key, "--print-value-only"], capture_output=True, timeout=30)
        return "".join(chr(c) for c in r.stdout[:60] if 32 <= c < 127)

    secret, plain = raw("/registry/secrets/team-records/db-password"), raw("/registry/namespaces/team-records")
    kept = "k8s:enc:kms:v2:keys" if JOINED else "k8s:enc:secretbox"
    record("Encrypt the cluster database", "read a secret straight from etcd", secret.startswith(kept), secret[:34], "team-records" in plain)


def placement():
    step = "Place workloads by sensitivity"
    k("-n", "team-shop", "delete", "pod", "probe-place", "--ignore-not-found")
    made = k("apply", "-f", "-", stdin=pod("probe-place", "team-shop", extra="nodeSelector: {node-restriction.kubernetes.io/pool: sensitive}"))
    time.sleep(6)
    where = k("-n", "team-shop", "get", "pod", "probe-place", "-o", "jsonpath={.status.phase} {.status.conditions[0].message}")
    k("-n", "team-shop", "delete", "pod", "probe-place", "--wait=false")
    sensitive = set(k("-n", "team-records", "get", "pods", "-o", "jsonpath={.items[*].spec.nodeName}").split())
    record(step, "ordinary workload asks for the sensitive machine", where.startswith("Pending") and "taint" in where, where or made, sensitive == {"osa-worker2"})
    control = "created" in dry(pod("probe-ok2", "team-shop"))
    for what, extra in (("names the taint", "tolerations: [{key: pool, operator: Exists}]"), ("accepts every taint", "tolerations: [{operator: Exists}]"), ("names the machine", "nodeName: osa-worker2")):
        got = dry(pod("probe-self", "team-shop", extra=extra))
        record(step, f"the workload grants itself the exception: it {what}", "sensitive-machines" in got or "denied" in got, got, control)


def entrance():
    step = "Admit outside requests"
    ip = address("osa-worker")
    port = k("-n", "ingress", "get", "svc", "entrance-istio", "-o", "jsonpath={.spec.ports[?(@.port==443)].nodePort}")
    base = ["--resolve", f"shop.osa.test:{port}:{ip}", "--cacert", f"{LAB}/keys/entrance.crt"]
    url = f"https://shop.osa.test:{port}/"
    page = run(["curl", "-s", "-m", "8", *base, url])
    record(step, "a page through the entrance, web, orders, records and database", '"records": 25' in page, page)
    time.sleep(3)
    with cf.ThreadPoolExecutor(30) as pool:
        codes = list(pool.map(lambda _: run(["curl", "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", *base, url + "healthz"]), range(120)))
    count = {c: codes.count(c) for c in sorted(set(codes))}
    record(step, "a burst of 120 requests", "429" in count and "200" in count, count, "records" in page)
    plain = run(["curl", "-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Host: shop.osa.test", f"http://{ip}:{port}/"])
    record(step, "plain HTTP on the TLS port", plain in ("000", "400"), plain)


def tokens():
    step, api = "Fetch a secret", "https://127.0.0.1:6443"

    def ask(token, path):
        return status(api + path, "-H", f"Authorization: Bearer {token}")

    token = k("-n", "team-shop", "create", "token", "web", "--duration=10m")
    other = ask(token, "/api/v1/namespaces/team-records/secrets/db-password")
    record(step, "a valid token asks for another team's secret", other == "403", other, ask(token, "/apis") == "200")
    k("apply", "-f", "-", stdin=pod("probe-bound", "team-shop"))
    bound = k("-n", "team-shop", "create", "token", "default", "--bound-object-kind", "Pod", "--bound-object-name", "probe-bound")
    before = ask(bound, "/apis")
    k("-n", "team-shop", "delete", "pod", "probe-bound", "--grace-period=0", "--force")
    after = ""
    for _ in range(8):
        time.sleep(3)
        after = ask(bound, "/apis")
        if after == "401":
            break
    record(step, "a token bound to a pod that is gone", after == "401", f"before {before}, after {after}", before == "200")


def settings():
    k("create", "clusterrolebinding", "probe-admin", "--clusterrole=cluster-admin", "--serviceaccount=team-shop:web")
    found = json.loads(k("get", "clusterrolebindings", "-o", "json"))["items"]
    k("delete", "clusterrolebinding", "probe-admin")
    full = sorted(b["metadata"]["name"] for b in found if b["roleRef"]["name"] == "cluster-admin")
    record("Check the cluster's settings", "a new cluster-admin binding shows in the next check", "probe-admin" in full, ", ".join(full), len(full) > 1)
    machines = json.loads(k("get", "nodes", "-o", "json"))["items"]
    ok = len(machines) == 3 and all(m["status"]["nodeInfo"]["kubeletVersion"].startswith("v1.36.") for m in machines)
    record("Upgrade and replace machines", "version and age of every machine", ok, "; ".join(f"{m['metadata']['name']} {m['status']['nodeInfo']['kubeletVersion']} {m['metadata']['creationTimestamp'][:10]}" for m in machines))


def certificates():
    """Two callers that the network lets through, because they carry the label of a workload on the allow-list."""
    step, host = "Call another service", "records.team-records.svc.cluster.local"
    both = pod("probe-who", "team-shop", labels="{app: orders}") + "---\n" + pod("probe-bare", "team-shop", labels='{app: orders, sidecar.istio.io/inject: "false"}')
    # Istio's webhook adds the certificate's side of a pod, and the cluster refuses the pod when that webhook doesn't answer in time.
    # A controller would ask again, so this does too. What the cluster said the first time stays in the evidence.
    made, until = k("apply", "-f", "-", stdin=both), time.time() + 40
    while "not found" in k("-n", "team-shop", "get", "pod", "probe-who", "probe-bare", "--no-headers") and time.time() < until:
        time.sleep(3)
        made += " | asked again: " + k("apply", "-f", "-", stdin=both)
    ready = k("-n", "team-shop", "wait", "--for=condition=Ready", "pod/probe-who", "pod/probe-bare", "--timeout=50s")
    # A new pod's first call sometimes gets no answer, so ask again for up to 20 seconds. An open door still fails the check.
    who, until = "", time.time() + 20
    while "403" not in who and "open" not in who and time.time() < until:
        who = connect("team-shop", "probe-who", host, 8080)
    bare = connect("team-shop", "probe-bare", host, 8080)
    k("-n", "team-shop", "delete", "pod", "probe-who", "probe-bare", "--grace-period=0", "--force")
    listed = connect("team-shop", "deploy/orders", host, 8080) == "open"
    record(step, "a caller with a certificate, whose identity isn't on the list", "403" in who, f"{who} | the cluster said: {made} | {ready}", listed)
    record(step, "a caller with no certificate", "closed" in bare and "Timeout" not in bare, f"{bare} | the cluster said: {made} | {ready}", listed)


def isolated():
    step, ns, host = "Isolate the compromised workload", "team-shop", "records.team-records.svc.cluster.local"
    for deploy in ("deploy/orders", "deploy/web"):
        k("-n", ns, "rollout", "status", deploy, "--timeout=60s")
    name, ip, node = k("-n", ns, "get", "pods", "-l", "app=orders", "-o", "jsonpath={.items[0].metadata.name} {.items[0].status.podIP} {.items[0].spec.nodeName}").split()
    before = connect(ns, name, host, 8080)
    k("apply", "-f", "-", stdin=DENY_ALL)
    time.sleep(5)
    after = connect(ns, name, host, 8080)
    k("-n", ns, "delete", "networkpolicy", "isolate")
    record(step, "a deny-all policy by itself leaves the allowed traffic open, so it isn't enough", after == "open", after, before == "open")
    held = subprocess.Popen(["kubectl", "-n", ns, "exec", name, "--", "python", "-c", HELD, host, "13"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(3)
    k("-n", ns, "label", "pod", name, "app-", "osa.lab/quarantine=true")
    time.sleep(3)
    for way in ("-s", "-d"):
        run(["docker", "exec", node, "conntrack", "-D", way, ip])
    new, old = connect(ns, name, host, 8080), held.communicate(timeout=40)[0].strip().split("\n")[-1]
    record(step, "labels removed and open connections cut: a new request and an open session", "closed" in new and old == "cut", f"new {new}; open session {old}", before == "open")
    k("-n", ns, "rollout", "status", "deploy/orders", "--timeout=40s")
    record(step, "a clean copy takes over", connect(ns, "deploy/web", "orders.team-shop.svc.cluster.local", 8080) == "open", "the shop still works")
    k("-n", ns, "delete", "pod", name, "--grace-period=0", "--force")


def restored():
    k("-n", "team-shop", "set", "env", "deploy/web", "NEXT=http://changed.by.hand:8080/")
    k("-n", "team-shop", "scale", "deploy/web", "--replicas=1")
    start, ok = time.time(), False
    while time.time() - start < 100 and not ok:
        time.sleep(3)
        spec = json.loads(k("-n", "team-shop", "get", "deploy", "web", "-o", "json"))["spec"]
        ok = spec["replicas"] == 2 and "changed.by.hand" not in json.dumps(spec)
    took = time.time() - start
    # The controller's own log: a cluster that has run for hours merges repeated events and drops some
    log = k("-n", "flux-system", "logs", "deploy/kustomize-controller", f"--since={int(took) + 5}s")
    told = [line for line in log.splitlines() if '"Deployment/team-shop/web":"configured"' in line]
    by_hand = run(["sudo", "grep", "-c", "changed.by.hand", f"{LAB}/evidence/audit/audit.log"])
    record("Change an application", "a change by hand is restored and reported", ok and told and int(by_hand) > 0, f"restored in {took:.0f} s; Flux reported it {len(told)} times; audit lines {by_hand}")


def alerts():
    log = f"{LAB}/evidence/events/falco.jsonl"
    size = os.path.getsize(log)
    run(["script", "-qec", "kubectl -n team-shop exec -it deploy/orders -- sh -c 'id; sleep 1'", "/dev/null"], timeout=30)
    time.sleep(4)
    with open(log) as lines:
        lines.seek(size)
        new = [json.loads(line) for line in lines if line.startswith("{")]
    hit = [e for e in new if "shell" in e["rule"].lower()]
    other = ", ".join(sorted({e["rule"] for e in new}))
    record("Send events and alerts", "a shell in a container raises an alert outside the cluster", hit, hit[0]["output"] if hit else f"no shell alert among {len(new)}: {other}")


TOOK = {}


def guarded(test):
    start = time.time()
    try:
        test()
    except Exception as error:
        record(test.__name__, "the test itself failed", False, f"{type(error).__name__} {error}")
    TOOK[test.__name__] = round(time.time() - start)


if __name__ == "__main__":
    begun = time.time()
    with cf.ThreadPoolExecutor(4) as pool:
        list(pool.map(guarded, [closed_control_plane, teams_apart, deploy_right, unsafe_refused, etcd_encrypted, placement, entrance, tokens, settings]))
    # These change what runs. The restore waits for the next delivery, so two that touch other workloads run beside it.
    with cf.ThreadPoolExecutor(2) as pool:
        waiting = pool.submit(guarded, restored)
        guarded(certificates)
        guarded(alerts)
        waiting.result()
    guarded(isolated)
    try:
        again = json.load(open(f"{LAB}/evidence/rebuild.json"))
        record("Rebuild the cluster from code", "the same workloads and rules came back from code", again["same"], f"{again['seconds']} s")
        record("Rebuild the cluster from code", "a service token from the old cluster is refused", again["token"] == "401", again["token"])
        record("Rebuild the cluster from code", "the old administrator certificate is refused", "nauthorized" in again["admin"] or "must be logged in" in again["admin"], again["admin"])
    except FileNotFoundError:
        pass
    machine = json.loads(k("version", "-o", "json"))["serverVersion"]["gitVersion"]
    steps = []
    for ident, does, waits in STEPS:
        checks = [{key: r[key] for key in ("test", "pass", "control")} for r in OUT if r["step"] == does]
        covered = "not tested" if not checks else "failing" if not all(c["pass"] for c in checks) else "in part" if waits else "in full"
        steps.append({"id": ident, "step": does, "tested": covered, "waits": waits, "checks": checks})
    result = {"pattern": "SP-059", "when": time.strftime("%Y-%m-%d", time.gmtime()), "kubernetes": machine, "passed": sum(r["pass"] for r in OUT), "checks": len(OUT), "complete": all(r["pass"] for r in OUT), "steps": steps}
    for path in places(Path(HERE)):
        with open(path, "w") as out:
            json.dump(result, out, indent=2)
            out.write("\n")
    for r in sorted(OUT, key=lambda r: (r["pass"], r["step"])):
        control = "" if r["control"] is None else f" | control {'ok' if r['control'] else 'FAILED'}"
        print("pass" if r["pass"] else "FAIL", "|", r["step"], "|", r["test"] + control, "" if r["pass"] else "| " + r["got"])
    full = sum(x["tested"] == "in full" for x in steps)
    print(f"{result['passed']} of {len(OUT)} checks pass. Steps tested: {full} in full, {sum(x['tested'] == 'in part' for x in steps)} in part, of {len(steps)}. {time.time() - begun:.0f} s")
    print("slowest:", ", ".join(f"{name} {took} s" for name, took in sorted(TOOK.items(), key=lambda t: -t[1])[:5]))
    raise SystemExit(0 if result["passed"] == len(OUT) else 1)
