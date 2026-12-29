#!/usr/bin/env python3
"""
The command at each desk. It uses OpenSSL 3.5 for all cryptography.

    crypto scan                     connect to every system, look at stored keys and signatures, and write the inventory (CBOM)
    crypto rank                     what to move next, with its owner and its date
    crypto apply before|after       put one of the two policies in force
    crypto chains                   the algorithm at each level of every certificate chain
    crypto sessions                 which key exchange clients agreed, from the logs
    crypto backup | keys | read     write a backup, show how each one's key is wrapped, or open the newest
    crypto rewrap                   wrap every backup's key again, as the policy says
    crypto sign 1.4 | install 1.4   sign a release, or install it after checking every signature
    crypto exposed X25519           everything that depends on an algorithm
    crypto drill                    replace the issuing authority and every certificate, against the clock
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CONF, TRUST, SERVED, DATA, INVENTORY, LOGS = (Path(p) for p in ("/conf", "/trust", "/served", "/data", "/inventory", "/logs"))
SERVERS = {"www": ("www.osa.test", 443), "payments": ("payments.osa.test", 443), "gateway": ("gateway.osa.test", 443), "controller": ("controller.osa.test", 443)}
REACHED = ("www", "payments", "gateway")   # the old controller answers the gateway and nobody else
KINDS = {"P-256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "P-384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "RSA-2048": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
         **{k: ["-algorithm", k] for k in ("ML-DSA-65", "ML-DSA-87", "ML-KEM-768")}}
PLAIN = {"prime256v1": "P-256", "secp384r1": "P-384"}   # one name for each curve, whatever OpenSSL or nginx calls it
RESTS_ON = {"ECDH-P256": "P-256", "ECDSA-P384": "P-384"}
SAFE = ("ML-KEM", "ML-DSA", "SLH-DSA", "X25519MLKEM768")
CLASSIC = ("-groups", "X25519:P-256", "-sigalgs", "ECDSA+SHA384:ECDSA+SHA256:RSA-PSS+SHA256")   # a client from before 2024
os.umask(0o027)


def ssl(*args, stdin=None, fine=False):
    got = subprocess.run(["openssl", *map(str, args)], input=stdin, capture_output=True, timeout=30)
    if got.returncode and not fine:
        raise SystemExit(f"openssl {args[0]}: {got.stderr.decode(errors='replace').strip()[-300:]}")
    return got.stdout


def new_key(path, kind):
    ssl("genpkey", *KINDS[kind], "-out", path)
    path.chmod(0o640)


def put(path, data, mode=0o644):
    """In place, so that a reader sees either the old text or the new."""
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(path.name + ".new")
    new.write_bytes(data if isinstance(data, bytes) else data.encode())
    new.chmod(mode)
    new.rename(path)


def policy():
    return json.loads((CONF / "policy.json").read_text())


def alert(what, **more):
    with (INVENTORY / "alerts.jsonl").open("a") as log:
        log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "alert": what, **more}) + "\n")


# Certificates: two chains, each with a root and an issuing authority of its own
def authority(folder, root_kind, issuing_kind, name):
    folder.mkdir(parents=True, exist_ok=True)
    if not (folder / "root.pem").exists():
        new_key(folder / "root.key", root_kind)
        ssl("req", "-x509", "-key", folder / "root.key", "-out", folder / "root.pem", "-days", 90, "-subj", f"/O=OSA labs/CN={name} root", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    new_key(folder / "issuing.key", issuing_kind)
    signed(folder / "issuing.key", folder / "issuing.pem", f"{name} issuing {time.strftime('%H:%M:%S')}", folder / "root", "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")


def signed(key, out, name, by, more):
    with tempfile.TemporaryDirectory() as t:
        (Path(t) / "ext").write_text(more)
        asked = ssl("req", "-new", "-key", key, "-subj", f"/O=OSA labs/CN={name}")
        out.write_bytes(ssl("x509", "-req", *(["-sha384"] if "/old/" in str(by) else []), "-CA", f"{by}.pem", "-CAkey", f"{by}.key", "-days", 30, "-extfile", f"{t}/ext", stdin=asked))


def issue(server, chain, kind):
    """A new key and certificate for one server, from one of the chains."""
    folder, by = SERVED / server, TRUST / chain
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as t:
        key, cert = Path(t) / "key", Path(t) / "cert"
        ssl("genpkey", *KINDS[kind], "-out", key)
        signed(key, cert, SERVERS[server][0], by / "issuing", f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:{SERVERS[server][0]}\n")
        put(folder / f"{chain}.pem", key.read_bytes() + cert.read_bytes() + (by / "issuing.pem").read_bytes(), 0o640)


def settings(server, law):
    """One server's settings, written from the policy. Nobody types an algorithm into a server."""
    chains = [c for c in law["chains"]]
    # The slash puts the preferred group in a tier of its own. Without it OpenSSL takes whatever group the client sent a key for, and a client
    # that knows both and sends one for X25519 only would stay classical
    groups = "/".join(":".join(tier) for tier in (law["groups"]["prefer"], [] if server in law["hybrid_only"] else law["groups"]["allow"]) if tier)
    certs = "\n".join(f"    ssl_certificate /served/{server}/{c}.pem; ssl_certificate_key /served/{server}/{c}.pem;" for c in chains)
    behind = """
      proxy_pass https://controller.osa.test;
      proxy_ssl_protocols TLSv1.2; proxy_ssl_certificate /served/gateway/device.pem; proxy_ssl_certificate_key /served/gateway/device.pem;
      proxy_ssl_trusted_certificate /served/gateway/controller-ca.pem; proxy_ssl_verify on; proxy_ssl_name controller.osa.test;""" if server == "gateway" else f"return 200 '{server} says hello\\n';"
    return f"""# Written by `crypto apply` from the policy. Change the policy, and not this file.
pid /tmp/nginx.pid; worker_processes 1; error_log /logs/{server}.error.log info;
events {{ worker_connections 256; }}
http {{
  client_body_temp_path /tmp/a; proxy_temp_path /tmp/b; fastcgi_temp_path /tmp/c; uwsgi_temp_path /tmp/d; scgi_temp_path /tmp/e;
  log_format session escape=json '{{"time":"$time_iso8601","server":"{server}","from":"$remote_addr","protocol":"$ssl_protocol","group":"$ssl_curve","status":$status}}';
  access_log /logs/{server}.jsonl session;
  server {{
    listen 443 ssl; server_name {SERVERS[server][0]};
    ssl_protocols TLSv1.3; ssl_ecdh_curve {groups}; ssl_session_tickets off;
{certs}
    location / {{ {behind} }}
  }}
}}
"""


def apply(which):
    law = json.loads(Path(f"/policy/{which}.json").read_text())
    if not (TRUST / "new/root.pem").exists():
        authority(TRUST / "new", "ML-DSA-87", "ML-DSA-65", "new chain")
    kind = law["old_chain"]
    if not (TRUST / "old/kind").exists() or (TRUST / "old/kind").read_text() != kind:
        for file in (TRUST / "old").glob("*"):
            file.unlink()
        authority(TRUST / "old", kind, kind, "old chain")
        (TRUST / "old/kind").write_text(kind)
    for server in ("www", "payments", "gateway"):
        issue(server, "old", kind)
        issue(server, "new", "ML-DSA-65")
        put(CONF / f"{server}.conf", settings(server, law))
    put(SERVED / "trust.pem", (TRUST / "old/root.pem").read_bytes() + (TRUST / "new/root.pem").read_bytes())
    put(CONF / "policy.json", json.dumps({**law, "name": which}, indent=2) + "\n")
    print(f"policy \"{which}\" is in force: {law['about']}")


# Looking at what is really there
def pems(text):
    return re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)


def key_of(pem):
    about = ssl("x509", "-noout", "-text", stdin=pem.encode()).decode()
    kind = re.search(r"Public Key Algorithm: (\S+)", about)[1]
    curve, bits = re.search(r"NIST CURVE: (\S+)", about), re.search(r"Public-Key: \((\d+) bit\)", about)
    return {"name": re.search(r"Subject:.*CN ?= ?([^\n,]+)", about)[1], "key": curve[1] if curve else f"RSA-{bits[1]}" if kind == "rsaEncryption" else kind}


def handshake(server, *more):
    host, port = SERVERS[server]
    got = subprocess.run(["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts", "-ign_eof", *more], input=b"GET / HTTP/1.0\r\n\r\n", capture_output=True, timeout=12)
    text = (got.stdout + got.stderr).decode(errors="replace")
    group = re.search(r"Negotiated TLS1.3 group: (\S+)", text) or re.search(r"Server Temp Key: (?:ECDH, )?([^,\n]+)", text) or re.search(r"Peer Temp Key: (?:ECDH, )?([^,\n]+)", text)
    protocol = re.search(r"^New, (TLSv[\d.]+)|Protocol\s*: (TLSv[\d.]+)", text, re.M)
    return {"group": PLAIN.get(group[1].strip(), group[1].strip()) if group and group[1] != "<NULL>" else None, "protocol": next((p for p in protocol.groups() if p), None) if protocol else None, "chain": [key_of(p) for p in pems(text)]}


def old_system():
    """Nobody else may connect to the controller, so its facts come from its own record of the gateway's calls, and from the certificate the gateway trusts."""
    handshake("gateway")
    time.sleep(0.5)
    rows = [json.loads(line) for line in (LOGS / "controller.jsonl").read_text().splitlines()]
    last = [r for r in rows if r["device"] == "SUCCESS"][-1]
    return {"groups": [PLAIN.get(last["group"], last["group"])], "protocols": [last["protocol"]], "certificate_keys": [key_of((SERVED / "gateway/controller-ca.pem").read_text())["key"]]}


def scan():
    found, parts = {}, []
    tries = [(), CLASSIC, *(("-groups", group) for group in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "P-256", "P-384"))]
    for server in REACHED:
        with ThreadPoolExecutor(8) as pool:
            offers = [o for o in pool.map(lambda more: handshake(server, *more), tries) if o["group"]]
        found[server] = {"groups": sorted({o["group"] for o in offers}), "protocols": sorted({o["protocol"] for o in offers if o["protocol"]}), "certificate_keys": sorted({level["key"] for o in offers for level in o["chain"]})}
    found["controller"] = old_system()
    found["backups"] = {"wrapped_with": sorted({r["wrapped_with"] for r in records()})}
    found["releases"] = {"signatures": sorted({s for r in (DATA / "releases").glob("*/signatures.json") for s in json.loads(r.read_text())})}
    register = json.loads(Path("/register.json").read_text())
    for system, facts in found.items():
        for use, names in facts.items():
            if use != "protocols":
                parts += [{"type": "cryptographic-asset", "bom-ref": f"{system}/{use}/{name}", "name": name, "cryptoProperties": {"assetType": "algorithm"},
                           "properties": [{"name": "system", "value": system}, {"name": "use", "value": use}, {"name": "owner", "value": register[system]["owner"]}, {"name": "move_by", "value": register[system]["move_by"]},
                                          {"name": "quantum_safe", "value": str(name.startswith(SAFE)).lower()}]} for name in names]
    put(INVENTORY / "cbom.json", json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, "components": parts}, indent=2) + "\n")
    for system, facts in found.items():
        print(f"{system:<11}" + "; ".join(f"{use.replace('_', ' ')}: {', '.join(names) or 'none found'}" for use, names in facts.items()))


def listed():
    if not (INVENTORY / "cbom.json").exists():
        raise SystemExit("there is no inventory yet. Run: crypto scan")
    for part in json.loads((INVENTORY / "cbom.json").read_text())["components"]:
        yield part["name"], {p["name"]: p["value"] for p in part["properties"]}


def rank():
    """Exposed systems first, then by how long the data must stay secret and how long the move takes."""
    register, uses = json.loads(Path("/register.json").read_text()), {}
    for name, facts in listed():
        uses.setdefault((facts["system"], facts["use"]), {})[name] = facts["quantum_safe"] == "true"
    weak = {}
    for (system, use), names in uses.items():
        # A classical certificate or signature beside a post-quantum one is part of the plan, on P-384 or RSA-3072. A classical key exchange isn't
        old = [n for n, safe in names.items() if not safe and (use in ("groups", "wrapped_with") or n in ("P-256", "RSA-2048") or not any(names.values()))]
        weak.setdefault(system, []).extend(old)
    order = sorted((s for s in weak if weak[s]), key=lambda s: (-register[s]["exposed"], -(register[s]["secret_until"] + register[s]["months_to_move"] / 12)))
    for place, system in enumerate(order, 1):
        r = register[system]
        print(f"{place}. {system}: {', '.join(sorted(set(weak[system])))}. Owner {r['owner']}, move by {r['move_by']}, secret until {r['secret_until']} ({r['holds'].lower()})")
    print(f"{len(order)} of {len(register)} systems still have something to move")


def chains():
    for server in REACHED:
        for client, offer in (("a new client", ()), ("an old client", CLASSIC)):
            got = handshake(server, *offer)["chain"]
            print(f"{server:<10}{client:<15}" + (" < ".join(level["key"] for level in got) or "refused"))
    print("roots     " + ", ".join(f"{r['key']} ({r['name']})" for r in map(key_of, pems((SERVED / "trust.pem").read_text()))))


def sessions():
    count = {}
    for log in LOGS.glob("*.jsonl"):
        for line in log.read_text().splitlines():
            row = json.loads(line)
            count.setdefault(row["server"], {}).setdefault(row["group"], 0)
            count[row["server"]][row["group"]] += 1
    for server, groups in sorted(count.items()):
        print(f"{server:<11}" + ", ".join(f"{group} {n}" for group, n in sorted(groups.items(), key=lambda x: -x[1])))


# Stored data: one AES-256 key for each backup, wrapped with the custodian's key
def records():
    return [json.loads(p.read_text()) for p in sorted((DATA / "backups").glob("*.json"))]


def shared(kind, secret):
    return hashlib.sha256(b"osa-labs data key " + kind.encode() + secret).digest()


def wrap(data_key, kind):
    """The data key, masked with a secret that only the holder of the private key can work out again. A lab's short form of KEM and wrap."""
    folder = TRUST / "data"
    folder.mkdir(parents=True, exist_ok=True)
    private = folder / f"{kind}.key"
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        if kind == "ML-KEM-768":
            if not private.exists():
                new_key(private, "ML-KEM-768")
            (t / "pub").write_bytes(ssl("pkey", "-in", private, "-pubout"))
            ssl("pkeyutl", "-encap", "-pubin", "-inkey", t / "pub", "-secret", t / "secret", "-out", t / "out")
        else:
            if not private.exists():
                new_key(private, "P-256")
            new_key(t / "one", "P-256")
            (t / "pub").write_bytes(ssl("pkey", "-in", private, "-pubout"))
            ssl("pkeyutl", "-derive", "-inkey", t / "one", "-peerkey", t / "pub", "-out", t / "secret")
            (t / "out").write_bytes(ssl("pkey", "-in", t / "one", "-pubout"))
        mask = shared(kind, (t / "secret").read_bytes())
        return {"wrapped_with": kind, "sent": base64.b64encode((t / "out").read_bytes()).decode(), "key": base64.b64encode(bytes(a ^ b for a, b in zip(data_key, mask))).decode(), "check": hashlib.sha256(data_key).hexdigest()[:16]}


def unwrap(record):
    kind, private = record["wrapped_with"], TRUST / "data" / f"{record['wrapped_with']}.key"
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "in").write_bytes(base64.b64decode(record["sent"]))
        if kind == "ML-KEM-768":
            ssl("pkeyutl", "-decap", "-inkey", private, "-in", t / "in", "-secret", t / "secret")
        else:
            ssl("pkeyutl", "-derive", "-inkey", private, "-peerkey", t / "in", "-out", t / "secret")
        key = bytes(a ^ b for a, b in zip(base64.b64decode(record["key"]), shared(kind, (t / "secret").read_bytes())))
    if hashlib.sha256(key).hexdigest()[:16] != record["check"]:
        raise SystemExit("the key doesn't fit this backup")
    return key


def backup(text="25 customer records, made up"):
    name, key, iv = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 1000:03}", os.urandom(32), os.urandom(16)
    sealed = ssl("enc", "-aes-256-ctr", "-K", key.hex(), "-iv", iv.hex(), stdin=text.encode())
    put(DATA / "backups" / f"{name}.json", json.dumps({"backup": name, "cipher": "AES-256", "iv": iv.hex(), "data": base64.b64encode(sealed).decode(), **wrap(key, policy()["data_keys"])}, indent=2) + "\n")
    print(f"backup {name}, its key wrapped with {policy()['data_keys']}")


def keys():
    for r in records():
        print(f"backup {r['backup']}: {r['cipher']}, key wrapped with {r['wrapped_with']}")


def read():
    r = records()[-1]
    print(ssl("enc", "-d", "-aes-256-ctr", "-K", unwrap(r).hex(), "-iv", r["iv"], stdin=base64.b64decode(r["data"])).decode())


def rewrap():
    kind, done = policy()["data_keys"], 0
    for r in records():
        if r["wrapped_with"] != kind:
            put(DATA / "backups" / f"{r['backup']}.json", json.dumps({**r, **wrap(unwrap(r), kind)}, indent=2) + "\n")
            done += 1
    for old in (TRUST / "data").glob("*.key"):
        if old.stem != kind:
            old.unlink()
    print(f"{done} keys wrapped again with {kind}. The data itself stays as it is")


# Releases: every signature that the policy asks for
def sign(version):
    folder, seals = DATA / "releases" / version, {}
    text = f"made-up program {version}\n".encode()
    put(folder / "program", text)
    for kind in policy()["signatures"]:
        private, curve = TRUST / "code" / f"{kind}.key", {"ECDSA-P384": "P-384"}.get(kind, kind)
        private.parent.mkdir(parents=True, exist_ok=True)
        if not private.exists():
            new_key(private, curve)
        put(SERVED / "code" / f"{kind}.pub", ssl("pkey", "-in", private, "-pubout"))
        with tempfile.NamedTemporaryFile() as t:
            Path(t.name).write_bytes(text)
            seals[kind] = base64.b64encode(ssl("pkeyutl", "-sign", "-inkey", private, "-rawin", *(["-digest", "sha384"] if curve == "P-384" else []), "-in", t.name)).decode()
    put(folder / "signatures.json", json.dumps(seals, indent=2) + "\n")
    print(f"release {version} is signed with {' and '.join(seals)}")


def install(version):
    def no(why):
        alert("an installer refused a release", release=version, why=why)
        raise SystemExit(f"refused: {why}")
    folder, now = DATA / "releases" / version, DATA / "installed"
    if not (folder / "program").exists():
        no("there is no such release")
    parts = [int(x) for x in version.split(".")]
    if now.exists() and parts < [int(x) for x in now.read_text().split(".")]:
        no(f"{now.read_text()} is installed, and this one is older")
    seals = json.loads((folder / "signatures.json").read_text())
    for kind in policy()["signatures"]:
        if kind not in seals:
            no(f"the {kind} signature is missing")
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "s").write_bytes(base64.b64decode(seals[kind]))
            good = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(SERVED / "code" / f"{kind}.pub"), "-rawin", *(["-digest", "sha384"] if kind == "ECDSA-P384" else []), "-in", str(folder / "program"), "-sigfile", f"{t}/s"], capture_output=True)
        if good.returncode:
            no(f"the {kind} signature doesn't match")
    put(now, version)
    print(f"installed {version}, after checking {', '.join(policy()['signatures'])}")


def exposed(algorithm):
    start = time.time()
    hits = [(facts["system"], facts["use"].replace("_", " "), name, facts["owner"]) for name, facts in listed() if RESTS_ON.get(name, name).lower() == algorithm.lower()]
    for system, use, name, owner in hits:
        print(f"{system}: {name} in its {use}. Owner {owner}")
    print(f"{len(hits)} {'place depends' if len(hits) == 1 else 'places depend'} on {algorithm}, found in {time.time() - start:.1f} s")


def drill():
    """The issuing authority of the new chain counts as broken: a new one, then a new certificate for every server, then the proof."""
    start, was = time.time(), {s: ssl("x509", "-noout", "-serial", stdin=(SERVED / s / "new.pem").read_bytes()).decode().strip() for s in ("www", "payments", "gateway")}
    authority(TRUST / "new", "ML-DSA-87", "ML-DSA-65", "new chain")
    for server in was:
        issue(server, "new", "ML-DSA-65")
    waiting = dict(was)
    while waiting and time.time() - start < 60:
        for server in list(waiting):
            got = subprocess.run(["openssl", "s_client", "-connect", "%s:%d" % SERVERS[server], "-servername", SERVERS[server][0]], input=b"", capture_output=True, timeout=12).stdout
            if b"BEGIN CERTIFICATE" in got and ssl("x509", "-noout", "-serial", stdin=got).decode().strip() != waiting[server]:
                del waiting[server]
        time.sleep(0.3)
    print(f"{len(was) - len(waiting)} of {len(was)} servers show a certificate from the new authority after {time.time() - start:.0f} s")


COMMANDS = {f.__name__: f for f in (scan, rank, apply, chains, sessions, backup, keys, read, rewrap, sign, install, exposed, drill)}
if __name__ == "__main__":
    if sys.argv[1:2] == [] or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__.strip())
    try:
        COMMANDS[sys.argv[1]](*sys.argv[2:])
    except PermissionError as error:
        sys.exit(f"refused: your desk has no right to {error.filename}")
    except FileNotFoundError as error:
        sys.exit(f"refused: your desk has no {error.filename}")
    except OSError as error:
        sys.exit(f"refused: {error}")
