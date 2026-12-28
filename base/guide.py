#!/usr/bin/env python3
"""
What is in a lab, from its guide.json and the cast in people.json.

    guide.py show      print the people, the ways in and first things to try, with this machine's addresses
    guide.py logins    give each person a way to sign in to the cluster: a certificate, or a stolen key for the tester
    guide.py desk      which kind of desk a person has in this lab. Fails when the lab hasn't got that person
    guide.py check     run every example and compare the answer
    guide.py readme    write every lab's README and the list of labs in the main one (needs no lab)
    guide.py readme --check    fail if one of them is out of step

A lab's README is written from four things, so all of them read alike: about.json (what it builds and needs),
guide.json (people, ways in, first things to try, notes), detections/ and results.json. Edit those, then run lab readme.
"""

import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("LAB_HOME", Path.home() / ".osa-labs"))
CAST = json.loads((ROOT / "people.json").read_text())


def run(*args, stdin=None):
    out = subprocess.run(args, input=stdin, capture_output=True, text=True)
    return (out.stdout + out.stderr).strip()


def addresses(lab):
    if not (ROOT / "labs" / lab / "nodes.json").exists():
        return {"lab": str(HOME)}
    ip = run("kubectl", "get", "node", "osa-worker", "-o", 'jsonpath={.status.addresses[?(@.type=="InternalIP")].address}')
    port = run("kubectl", "-n", "ingress", "get", "svc", "entrance-istio", "-o", "jsonpath={.spec.ports[?(@.port==443)].nodePort}")
    return {"ip": ip, "port": port, "lab": str(HOME)}


def fill(text, values):
    return re.sub(r"\{(\w+)\}", lambda m: values[m[1]], text)


def desk(guide, who):
    person = next((p for p in guide["people"] if p["who"] == who), None)
    if not person:
        return 1
    part = json.loads((HOME / "evidence/keys/ceremony.json").read_text())["custodians"].index(who) + 1 if person.get("desk") == "custodian" else ""
    print(person.get("desk", "cluster"), part)


def show(lab, guide):
    at = addresses(lab)
    print(f"\n{lab}: who is in it, how to get in, and what to try first\n\nPeople")
    for p in guide["people"]:
        c = CAST[p["who"]]
        print(f"  {'./lab as ' + p['who']:<15} {c['name']}, {c['role']}. {p['may']}")
    print("\nWays in")
    for e in guide["entryPoints"]:
        if "soc" in e["how"] and not (HOME / "soc").is_dir():
            continue
        print(f"  {e['name']:<15} {fill(e['at'], at)}\n  {'':<15} {fill(e['how'], at)}")
    print("\nTry these first")
    for t in guide["try"]:
        print(f"  {t['run']}\n      {t['expect']}")
    print(f"\nMore: labs/{lab}/README.md, and ./lab help for every command\n")


def logins(guide):
    folder = HOME / "people"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    cluster = json.loads(run("kubectl", "config", "view", "--raw", "-o", "json"))["clusters"][0]

    def save(p, user):
        who, out = p["who"], folder / f"{p['who']}.kubeconfig"
        out.write_text(json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": who, "clusters": [cluster], "users": [{"name": who, "user": user}],
                                   "contexts": [{"name": who, "context": {"cluster": cluster["name"], "user": who, "namespace": p["namespace"]}}]}))
        out.chmod(0o600)

    # A stolen key: the token of a service's own account.
    for p in (p for p in guide["people"] if "account" in p):
        token = run("kubectl", "-n", p["namespace"], "create", "token", p["account"], "--duration=720h")
        if token.count(".") != 2:
            sys.exit(f"no key for {p['who']}: {token[:200]}")
        save(p, {"token": token})
    for p in (p for p in guide["people"] if "group" in p):
        who, key = p["who"], folder / f"{p['who']}.key"
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", str(key))
        key.chmod(0o600)
        request = run("openssl", "req", "-new", "-key", str(key), "-subj", f"/O={p['group']}/CN={who}")
        body = {"apiVersion": "certificates.k8s.io/v1", "kind": "CertificateSigningRequest", "metadata": {"name": f"person-{who}"},
                "spec": {"request": base64.b64encode(request.encode() + b"\n").decode(), "signerName": "kubernetes.io/kube-apiserver-client", "usages": ["client auth"]}}
        run("kubectl", "delete", "csr", f"person-{who}", "--ignore-not-found")
        run("kubectl", "create", "-f", "-", stdin=json.dumps(body))
        run("kubectl", "certificate", "approve", f"person-{who}")
        run("kubectl", "wait", "csr", f"person-{who}", "--for=jsonpath={.status.certificate}", "--timeout=30s")
        signed = run("kubectl", "get", "csr", f"person-{who}", "-o", "jsonpath={.status.certificate}")
        if not signed or "rror" in signed:
            sys.exit(f"no certificate for {who}: {signed[:200]}")
        save(p, {"client-certificate-data": signed, "client-key-data": base64.b64encode(key.read_bytes()).decode()})
        key.unlink()


def check(lab, guide):
    wrong = 0
    for t in guide["try"]:
        got = subprocess.run(["bash", "-c", t["run"]], cwd=ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        ok = t["sees"].lower() in (got.stdout + got.stderr).lower()
        wrong += not ok
        print("pass" if ok else "FAIL", "|", t["run"], "" if ok else "| " + (got.stdout + got.stderr).strip()[:200])
    at = addresses(lab)
    for e in guide["entryPoints"]:
        if "soc" in e["how"] and not (HOME / "soc").is_dir():
            continue
        got = subprocess.run(["bash", "-c", fill(e["how"], at) + " >/dev/null"], cwd=ROOT, capture_output=True, stdin=subprocess.DEVNULL)
        wrong += got.returncode != 0
        print("FAIL" if got.returncode else "pass", "|", e["name"])
    return 1 if wrong else 0


ZONES = {"outside": "Outside", "dmz": "DMZ", "apps": "Applications", "data": "Data", "shared": "Shared services", "admin": "Administration", "security": "Security",
         "users": "Users", "cards": "Card systems", "recovery": "Recovery", "build": "Build machines", "old": "Old systems"}
WATCHES = {"falco": "Falco's events", "kubernetes": "The cluster's audit log"}


def table(head, rows):
    return "\n".join(["| " + " | ".join(cell.replace("|", "\\|") for cell in r) + " |" for r in [head, ["---"] * len(head), *rows]])


def sentence(text):
    return text[0].upper() + text[1:]


def page(folder):
    """The README of one lab."""
    lab, read = folder.name, lambda name: json.loads((folder / name).read_text())
    about, guide, last = read("about.json"), read("guide.json"), read("results.json")
    generic = {"ip": "<address>", "port": "<port>", "lab": "~/.osa-labs"}
    rules = sorted(folder.glob("detections/*/rule.yml"))
    field = lambda text, name: re.search(rf"^\s*{name}: *(.+)$", text, re.M)[1].strip("'\"")
    soc = [[field(r.read_text(), "title"), WATCHES[field(r.read_text(), "product")], f"`{r.parent.name}`"] for r in rules]
    needs = about["needs"]
    under = (folder / "uses.txt").read_text().split() if (folder / "uses.txt").exists() else []
    over = [p.parent.name for p in sorted(folder.parent.glob("*/uses.txt")) if lab in p.read_text().split()]
    named = lambda labs: " and ".join(f"[{n} {json.loads((folder.parent / n / 'guide.json').read_text())['title']}](../{n}/)" for n in labs)
    parts = [
        f"<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->\n# {lab} {guide['title']}",
        f"{about['builds']}\n\nIt builds [{lab} {guide['title']}](https://www.opensecurityarchitecture.org/patterns/{lab.lower()}/) with {', '.join(about['software'][:-1])} and {about['software'][-1]}.",
        "## Start",
        f"You need a VM that you can throw away, with {needs['system']}, {needs['memory']} of memory and {needs['disk']} of free disk. The first download is about {needs['download']}.",
        f"```\n./lab install {lab}\n./lab up {lab}" + (f"            # or: ./lab up {lab} --with soc" if soc else "") + "\n./lab guide                # who is in the lab, the ways in with their addresses, and what to try\n./lab test\n./lab down\n```",
        *(["## Builds on", f"This lab stands on {named(under)}. `./lab up {lab}` starts both, and `./lab test` runs the tests of both."] if under else []),
        *(["## Build on it", "Each of these labs stands on this one, and `./lab up` starts both:", "\n".join(f"- {named([p])}: `./lab up {p}`" for p in over)] if over else []),
        "## People",
        "The people are made up. Sign in as one of them to see the lab with their rights.",
        table(["Person", "Role", "Sign in", "What they can do"], [[CAST[p["who"]]["name"], CAST[p["who"]]["role"], f"`./lab as {p['who']}`", p["may"]] for p in guide["people"]]),
        "## Ways in",
        "`./lab guide` prints each address and the command that opens it. All of them answer on the VM only.",
        table(["Way in", "Address", "What it is"], [[e["name"], f"`{fill(e['at'], generic)}`", e["about"]] for e in guide["entryPoints"]]),
        "## Try these first",
        table(["Run", "Expect"], [[f"`{t['run']}`", t["expect"]] for t in guide["try"]]),
    ]
    if (folder / "connections.json").exists():
        parts += ["## The network",
                  "The lab uses the zones of [the lab network](../../README.md#the-lab-network). These connections are open, and the firewall closes every other one. `./lab network` counts how often each was used.",
                  table(["From", "To", "Port", "Why"], [[f"`{c['host']}`" if "host" in c else ZONES[c["from"]], f"`{c['to']}`" if "to" in c else "Nothing", str(c.get("port", "")), c["why"]] for c in read("connections.json")])]
    if soc:
        parts += ["## Attacks and detections",
                  f"`./lab up {lab} --with soc` adds [the virtual SOC](../../soc/). `./lab detect` runs each attack and times how long its rule takes to find it.",
                  table(["The rule finds", "It watches", "In `detections/`"], soc)]
    for pair in sorted(folder.glob("with/*/results.json")):
        other, both = pair.parent.name, json.loads(pair.read_text())
        steps = list(dict.fromkeys(c["step"] for c in both["checks"]))
        parts += [f"## Together with {other}", f"`./lab up {other} {lab}` puts both on one network. {json.loads((pair.parent / 'about.json').read_text())['builds']}",
                  f"The last run was on {both['when']}: {both['passed']} of {len(both['checks'])} checks passed.",
                  table(["What it shows", "How"], [[s, ". ".join(sentence(c["test"]) for c in both["checks"] if c["step"] == s)] for s in steps])]
    parts += ["## What is tested",
              f"The last run was on {last['when']}: {last['passed']} of {last['checks']} checks passed.",
              table(["Step of the pattern", "Tested", "Still to test"], [[s["step"], s["tested"], s["waits"]] for s in last["steps"]])]
    if guide.get("notes"):
        parts += ["## Good to know", "\n".join(f"- {n}" for n in guide["notes"])]
    return "\n\n".join(parts) + "\n"


def readme(check_only):
    folders, stale = sorted(p.parent for p in (ROOT / "labs").glob("*/guide.json")), []
    rows = []
    for f in folders:
        title, last = json.loads((f / "guide.json").read_text())["title"], json.loads((f / "results.json").read_text())
        full = sum(s["tested"] == "in full" for s in last["steps"])
        rows.append([f"[{f.name}](labs/{f.name}/)", f"[{title}](https://www.opensecurityarchitecture.org/patterns/{f.name.lower()}/)", f"{full} of {len(last['steps'])} in full", last["when"]])
    main = (ROOT / "README.md").read_text()
    listed, n = re.subn(r"(<!-- labs -->\n).*?(<!-- end -->)", lambda m: m[1] + "\n" + table(["Lab", "Pattern", "Steps tested", "Last run"], rows) + "\n\n" + m[2], main, flags=re.S)
    if n != 1:
        sys.exit("README.md has no place for the list of labs")
    for path, text in [(ROOT / "README.md", listed)] + [(f / "README.md", page(f)) for f in folders]:
        if not path.exists() or path.read_text() != text:
            stale.append(str(path.relative_to(ROOT)))
            if not check_only:
                path.write_text(text)
    print(("out of step, run ./lab readme: " if check_only else "written: ") + ", ".join(stale) if stale else "every README is in step")
    return 1 if stale and check_only else 0


if __name__ == "__main__":
    what = sys.argv[1]
    if what == "readme":
        sys.exit(readme("--check" in sys.argv))
    lab = sys.argv[2]
    guide = json.loads((ROOT / "labs" / lab / "guide.json").read_text())
    sys.exit({"show": lambda: show(lab, guide), "logins": lambda: logins(guide), "check": lambda: check(lab, guide), "desk": lambda: desk(guide, sys.argv[3])}[what]())
