#!/usr/bin/env python3
"""
What is in a lab, from its guide.json and the cast in people.json.

    guide.py show      print the personas, the entry points and the exercises, with this machine's addresses
    guide.py logins    give each person a way to sign in to the cluster: a certificate, or a stolen key for the tester
    guide.py desk      which kind of desk a person has in this lab. Fails when the lab hasn't got that person
    guide.py check     run every example and compare the answer
    guide.py readme    write every lab's README, and the tables in the main one and in base/README.md (needs no lab)
    guide.py readme --check    fail if one of them is out of step
    guide.py together SP-..    write down in together.json that these labs passed all their checks side by side

A lab's README is written from four things, so all of them read alike: about.json (what it builds and needs),
guide.json (personas, entry points, exercises, notes), detections/ and results.json. Edit those, then run lab readme.
"""

import base64
import functools
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import flow
import play
import plays
from network import NAMES, NET

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("LAB_HOME", Path.home() / ".osa-labs"))
CAST = json.loads((ROOT / "people.json").read_text())
NAMES = {n: (zone, address.replace(NET, "10.77", 1)) for n, (zone, address) in NAMES.items()}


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


def within(lab):
    """A lab and those it stands on."""
    return {lab}.union(*(within(name) for name in needs_labs(ROOT / "labs" / lab)))


def desk(guide, who):
    person = next((p for p in guide["people"] if p["who"] == who), None)
    if not person:
        return 1
    part = json.loads((HOME / "evidence/keys/ceremony.json").read_text())["custodians"].index(who) + 1 if person.get("desk") == "custodian" else ""
    print(person.get("desk", "cluster"), part)


def show(lab, guide):
    at = addresses(lab)
    print(f"\n{lab}: personas, entry points and exercises\n\nPersonas")
    for p in guide["people"]:
        c = CAST[p["who"]]
        print(f"  {'./lab as ' + p['who']:<15} {c['full']}, {c['role']}. {p['may']}")
    print("\nEntry points")
    for e in guide["entryPoints"]:
        if "soc" in e["how"] and not (HOME / "soc").is_dir():
            continue
        print(f"  {e['name']:<15} {fill(e['at'], at)}\n  {'':<15} {fill(e['how'], at)}")
    up = (HOME / "current").read_text().split() if (HOME / "current").exists() else []
    print("\nExercises" + (f". Other labs are up as well, so start with: export IN={lab}" if set(up) - within(lab) else ""))
    for t in guide["try"]:
        print(f"  {t['run'].replace('{lab}', at['lab'])}\n      {t['expect']}")
    print(f"\nMore: labs/{lab}/README.md, and ./lab help for every command\n")


def logins(guide, stolen=False):
    folder = HOME / "people"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    cluster = json.loads(run("kubectl", "config", "view", "--raw", "-o", "json"))["clusters"][0]
    # Each person works from a desk on the lab network, where the cluster has another address. Its certificate carries the machine's own name
    cluster["cluster"] |= {"server": "https://cluster.osa.test:6443", "tls-server-name": "osa-control-plane"}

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
    if stolen:   # a new round of a scenario: only that key again
        return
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


def changed(lab):
    """Exercises of a lab that come out differently while a higher lab is up. The higher one names them in its own guide.json, under `changes`."""
    up = (HOME / "current").read_text().split() if (HOME / "current").exists() else []
    return {title: other for other in up for title in json.loads((ROOT / "labs" / other / "guide.json").read_text()).get("changes", {}).get(lab, ())}


def check(lab, guide):
    wrong, at, other = 0, addresses(lab), changed(lab)
    for t in guide["try"]:
        if t["title"] in other:
            print("skip |", t["title"], f"| {other[t['title']]} changes what happens here")
            continue
        got = subprocess.run(["bash", "-c", t["run"].replace("{lab}", at["lab"])], cwd=ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "IN": lab})
        ok = (got.stdout + got.stderr).lower().count(t["sees"].lower()) >= t.get("times", 1)   # `times` is for an exercise that several people do
        wrong += not ok
        print("pass" if ok else "FAIL", "|", t["run"], "" if ok else "| " + (got.stdout + got.stderr).strip()[:700])
    for e in guide["entryPoints"]:
        if "soc" in e["how"] and not (HOME / "soc").is_dir():
            continue
        got = subprocess.run(["bash", "-c", fill(e["how"], at) + " >/dev/null"], cwd=ROOT, capture_output=True, stdin=subprocess.DEVNULL, env={**os.environ, "IN": lab})
        wrong += got.returncode != 0
        print("FAIL" if got.returncode else "pass", "|", e["name"])
    return 1 if wrong else 0


ZONES = {"outside": "Outside", "edge": "Between the firewalls", "dmz": "DMZ", "apps": "Applications", "data": "Data", "shared": "Shared services", "admin": "Administration", "security": "Security",
         "users": "Users", "cards": "Card systems", "recovery": "Recovery", "build": "Build machines", "old": "Old systems", "north": "Site North", "south": "Site South", "third": "Third place", "backup": "Production's backup", "clean": "Clean room", "response": "Response team", "agents": "Agents"}
WATCHES = {"falco": "Falco's events", "kubernetes": "The cluster's audit log", "linux": "The system logs of the machines"}


def table(head, rows, line="---"):
    return "\n".join(["| " + " | ".join(cell.replace("|", "\\|") for cell in r) + " |" for r in [head, ["---"] + [line] * (len(head) - 1), *rows]])


def sentence(text):
    return text[0].upper() + text[1:]


LABS = sorted(p.parent for p in (ROOT / "labs").glob("*/guide.json"))
TEXTS = {"README.md", "guide.json", "about.json", "results.json", "connections.json", "tests.py", "workloads.json", "uses.txt"}   # these describe or test. The other files are what a lab does


def brings_soc(lab):
    """The lab starts the virtual SOC itself, and loads the rules by a way of its own."""
    return '"$ROOT/soc/up.sh"' in (ROOT / "labs" / lab / "up.sh").read_text()


def needs_labs(folder):
    """uses.txt: the labs that have to run first, each with what this one takes from it."""
    file = folder / "uses.txt"
    return dict(line.split(" ", 1) for line in file.read_text().splitlines()) if file.exists() else {}


def addresses_of(folder):
    """The names on the lab network that a lab or a shared service answers to, from its Compose file or its list of machines."""
    text = (folder / "compose.yaml").read_text() if (folder / "compose.yaml").exists() else ""
    machines = json.loads((folder / "nodes.json").read_text()).values() if (folder / "nodes.json").exists() else ()
    return {name for name, (_, address) in NAMES.items() if re.search(re.escape(address) + r"(?!\d)", text.replace("${LAB_NET}", "10.77"))} | set(machines)


def stands_on(folder):
    """Every lab that this one requires, and those that they require."""
    return {y for x in needs_labs(folder) for y in {x, *stands_on(ROOT / "labs" / x)}}


def listed(names):
    return " and ".join([", ".join(names[:-1]), names[-1]] if names[1:] else names)


@functools.cache
def owners():
    """Which lab runs what. A shared service belongs to the lab that starts it."""
    own = {}
    for f in LABS:
        started = re.findall(r"services/([a-z-]+)/up\.sh", (f / "up.sh").read_text())
        for place in [f, *(ROOT / "services" / s for s in started)]:
            for name in addresses_of(place):
                own.setdefault(name, []).append(f.name)
    return own


def calls(folder, own):
    """What a lab's own code calls on another lab: the endpoints, and the identities that it registers."""
    found = {}
    for file in sorted(folder.rglob("*")):
        inside = file.relative_to(folder).parts
        if not file.is_file() or file.name in TEXTS or file.suffix == ".pyc" or inside[0] in ("detections", "with", "scenarios"):
            continue
        for name, port in re.findall(r"\b([a-z0-9-]+\.osa\.test):(\d+)", file.read_text(errors="ignore")):
            for lab in own.get(name, ()):
                if folder.name not in own[name]:
                    found.setdefault(lab, {}).setdefault(f"`{name}:{port}`")
    file = folder / "plane/Dockerfile"
    for image in re.findall(r"^FROM (osa-[a-z]+):lab", file.read_text(), re.M) if file.exists() else ():   # the image of another lab that this one's starts from
        for other in LABS:
            if other != folder and re.search(rf"-t {image}:lab|\bimage {image.removeprefix('osa-')}\b", (other / "up.sh").read_text()):
                found.setdefault(other.name, {}).setdefault(f"image `{image}:lab`")
    if (folder / "workloads.json").exists() and folder.name not in own["identity.osa.test"]:
        programs = json.loads((folder / "workloads.json").read_text())
        found.setdefault(own["identity.osa.test"][0], {}).setdefault("SPIFFE identities for " + ", ".join(f"`{p}`" for p in programs))
    return found


def ran_together(labs):
    """After a run of several labs in which every check passed. The matrix shows it."""
    if len(labs) < 2:
        return 0
    file, last = ROOT / "together.json", [json.loads((HOME / f"evidence/results-{lab}.json").read_text()) for lab in labs]
    runs = [r for r in json.loads(file.read_text()) if not set(r["labs"]) <= set(labs)] if file.exists() else []
    runs.append({"labs": sorted(labs), "when": max(r["when"] for r in last), "passed": sum(r["passed"] for r in last), "checks": sum(r["checks"] for r in last)})
    file.write_text("[\n" + ",\n".join("  " + json.dumps(r) for r in runs) + "\n]\n")
    print(f"{runs[-1]['passed']} of {runs[-1]['checks']} checks pass with {len(labs)} labs side by side")
    return 0


def in_use():
    host = {line.split(":")[0]: int(line.split()[1]) // 1024 for line in Path("/proc/meminfo").read_text().splitlines()}
    return host["MemTotal"] - host["MemAvailable"]


def memory(words):
    """Writes what it measures into memory.json, and base/README.md adds it up. base/alone.sh calls it with a lab, once that lab has run alone, or with "empty".

    Without a word it reads what each lab that is up holds. Docker's own figure counts file cache too, which Linux takes back when it needs the room,
    so this reads the rest from the control groups. What is left over goes to the containers in equal parts: Docker keeps a process for each.
    """
    file = ROOT / "memory.json"
    got = json.loads(file.read_text()) if file.exists() else {}
    if words[:1] == ["empty"]:
        got["empty"] = int(words[1])
    elif words:
        got.setdefault("alone", {})[words[0]] = {"at rest": int(words[1]), "at most": int(words[2])}
        got["alone"] = dict(sorted(got["alone"].items()))
    else:
        of_service = {s.name: f.name for s in (ROOT / "services").iterdir() if s.is_dir() for f in LABS if f"services/{s.name}/up.sh" in (f / "up.sh").read_text()}
        with_cluster = next((x for x in (HOME / "current").read_text().split() if (ROOT / "labs" / x / "nodes.json").exists()), None)
        held, parts, many = {"anon", "shmem", "kernel_stack", "pagetables", "percpu", "sock", "slab_unreclaimable"}, {}, {}
        for line in subprocess.run(["docker", "ps", "--no-trunc", "--format", "{{.Names}} {{.ID}}"], capture_output=True, text=True, check=True).stdout.splitlines():
            name, number = line.split()
            if not name.startswith("osa-"):
                continue
            lab, service = re.match(r"osa-(sp-\d{3})-", name), next((s for s in of_service if name.startswith(f"osa-{s}-")), None)
            what = lab[1].upper() if lab else of_service[service] if service else "soc" if name.startswith("osa-soc-") else "kali" if name.startswith("osa-kali") else "firewall" if name in ("osa-firewall", "osa-outer") else with_cluster
            if not what:
                sys.exit(f"No part of the lab is known for the container {name}, so nothing was written")
            try:
                stat = dict(x.split() for x in Path(f"/sys/fs/cgroup/system.slice/docker-{number}.scope/memory.stat").read_text().splitlines())
            except FileNotFoundError:   # it ended while we were looking
                continue
            parts[what], many[what] = parts.get(what, 0) + sum(int(stat.get(x, 0)) for x in held) / 2**20, many.get(what, 0) + 1
        whole = in_use()
        each = (whole - got["empty"] - sum(parts.values())) / sum(many.values())
        print(f"{sum(many.values())} containers, {each:.1f} MB beside each")
        if not 0 <= each < 40:
            sys.exit("The labs' figures don't fit what the machine has in use, so nothing was written. Measure again when nothing is starting.")
        got |= {"when": time.strftime("%Y-%m-%d"), "in use": whole, "parts": {k: round(v + each * many[k]) for k, v in sorted(parts.items())}}
    file.write_text(json.dumps(got, indent=2) + "\n")
    print(json.dumps(got))
    return 0


def memory_table():
    """What each lab adds to the others, and what it takes on a VM of its own."""
    got = json.loads((ROOT / "memory.json").read_text())
    parts, alone, gb = got["parts"], got["alone"], lambda mb: f"{mb / 1024:.1f} GB"

    def whole(lab):
        soc = {"soc"} if brings_soc(lab) else set()
        return {lab, *soc, *(y for x in needs_labs(ROOT / "labs" / lab) for y in whole(x))}

    def beside(lab):
        others = [{"soc": "the virtual SOC"}.get(x, x) for x in sorted(whole(lab) - {lab})]
        return ", with " + " and ".join([", ".join(others[:-1]), others[-1]] if others[1:] else others) if others else ""
    if lost := [f.name for f in LABS if f.name not in parts or f.name not in alone]:
        sys.exit(f"memory.json has no figure for {', '.join(lost)}. On a VM, run base/alone.sh {' '.join(lost)}. Then start every lab and run python3 base/guide.py memory")
    rows = [["Ubuntu and Docker", gb(got["empty"] + parts.get("firewall", 0)), "", ""]]
    rows += [[f"[{f.name}](../labs/{f.name}/)", gb(parts[f.name]), gb(alone[f.name]["at rest"]) + beside(f.name), gb(alone[f.name]["at most"])] for f in LABS]
    rows += [["[The virtual SOC](../soc/)", gb(parts["soc"]), "", ""]] if "soc" in parts else []
    rows += [["Everything at once", gb(got["in use"]), "", ""]]
    return table(["", "Adds", "Alone on a VM", "Peak, during its checks"], rows) + f"\n\nThe first two columns were measured with the labs idle. Measured on {got['when']}, on a VM with 16 GB of memory."


def memory_of(lab):
    got = json.loads((ROOT / "memory.json").read_text())
    if lab not in got["parts"] or lab not in got["alone"]:
        return ""   # memory_table says how to measure it
    rest, most, adds = (f"{mb / 1024:.1f} GB" for mb in (got["alone"][lab]["at rest"], got["alone"][lab]["at most"], got["parts"][lab]))
    return f"In our last run the VM used {rest} at rest and at most {most} during the checks. Beside labs that are already up, this one adds {adds}."


def together():
    """How the labs combine. It stops when what a lab says and what its code does differ."""
    own, wrong = owners(), []
    wrong += [f"{name} is claimed by {' and '.join(labs)}" for name, labs in own.items() if len(labs) > 1]
    rows, ran = [], json.loads((ROOT / "together.json").read_text()) if (ROOT / "together.json").exists() else []
    beside = {(a, b) for r in ran for a in r["labs"] for b in r["labs"]}
    for f in LABS:
        says, does = needs_labs(f), calls(f, own)
        pairs = {p.parent.name: json.loads(p.read_text()) for p in f.glob("with/*/results.json")}
        wrong += [f"{f.name} calls {', '.join(does[x])} of {x}, and uses.txt doesn't name {x}" for x in does if x not in says]
        wrong += [f"{f.name} names {x} in uses.txt, and its code calls nothing there" for x in says if x not in does]
        row = [f"[{f.name}](../labs/{f.name}/)"]
        for g in LABS:
            pair = pairs.get(g.name) or (json.loads(p.read_text()) if (p := g / "with" / f.name / "results.json").exists() else None)
            row.append("" if f == g else "●" if g.name in says else "○" if f.name in needs_labs(g) else f"+{len(pair['checks'])}" if pair
                       else "✕" if (f / "nodes.json").exists() and (g / "nodes.json").exists() else "·" if (f.name, g.name) in beside else "?")
        rows.append(row)
    if wrong:
        sys.exit("the labs and their code differ:\n  " + "\n  ".join(wrong))
    return table(["", *(f.name for f in LABS)], rows, ":-:")


@functools.cache
def products():
    """The products that run in the labs. It stops when a lab names one that parts.json doesn't have there."""
    all_of = sorted((p for p in json.loads((ROOT / "parts.json").read_text())["products"].values() if p.get("does") and p.get("tried_in")), key=lambda p: p["name"].casefold())
    if lost := [f"{f.name}: {name}" for f in LABS for name in json.loads((f / "about.json").read_text())["software"] if not any(name.casefold() in p["name"].casefold() and f.name in p["tried_in"] for p in all_of)]:
        sys.exit("parts.json doesn't say what these do, or that they run in that lab: " + ", ".join(lost))
    return all_of


@functools.cache
def names_of():
    """For each lab its names on the network, with the address and what answers there."""
    own, found = dict(owners()), {}
    for f in LABS:   # an address that a desk borrows for a moment
        for c in json.loads((f / "connections.json").read_text()) if (f / "connections.json").exists() else ():
            for end in ("host", "to"):
                own.setdefault(c.get(end), [f.name])
    about = {line.split()[2]: line.split(None, 3)[3] for line in (ROOT / "base/names.txt").read_text().splitlines() if line and not line.startswith("#")}
    if lost := [name for name in NAMES if name not in own]:
        sys.exit(f"base/names.txt has names that no lab uses: {', '.join(lost)}")
    for name, (_, address) in NAMES.items():
        found.setdefault(own[name][0], []).append([f"`{address}`", f"`{name}`", sentence(about[name])])
    return found


def last_rounds(lab, name):
    """The results of a scenario, one row for each back story."""
    played = [r for r in plays.rows() if r[:2] == (lab, name) and r[5]]
    told = any(r[2] for r in played)
    return table(["Last played", *(["Back story"] if told else []), "With the response", "Without it"], [[r[5], *([f"`{r[2]}`" if r[2] else ""] if told else []), r[3], r[4]] for r in played]) if played else "Nobody has published a round of it yet."


def page(folder):
    """The README of one lab."""
    lab, read = folder.name, lambda name: json.loads((folder / name).read_text())
    about, guide, last = read("about.json"), read("guide.json"), read("results.json")
    generic = {"ip": "<address>", "port": "<port>", "lab": "~/.osa-labs"}
    rules = sorted(folder.glob("detections/*/rule.yml"))
    field = lambda text, name: re.search(rf"^\s*{name}: *(.+)$", text, re.M)[1].strip("'\"")
    soc = [[field(r.read_text(), "title"), WATCHES[field(r.read_text(), "product")], f"`{r.parent.name}`"] for r in rules]
    needs = about["needs"]
    under = needs_labs(folder)
    over = [p.name for p in LABS if lab in needs_labs(p)]
    named = lambda labs: " and ".join(f"[{n} {json.loads((folder.parent / n / 'guide.json').read_text())['title']}](../{n}/)" for n in labs)
    parts = [
        f"<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->\n# {lab} {guide['title']}",
        f"{about['builds']}\n\nIt builds [{lab} {guide['title']}](https://www.opensecurityarchitecture.org/patterns/{lab.lower()}/) with {', '.join(about['software'][:-1])}{' and ' if about['software'][1:] else ''}{about['software'][-1]}.",
        "## Start",
        f"Use a disposable VM with {needs['system']}, {needs['memory']} of memory and {needs['disk']} of free disk. The first run downloads about {needs['download']}. {memory_of(lab)}",
        f"```\n./lab install {lab}\n./lab up {lab}" + (f"            # or: ./lab up {lab} --with soc" if soc and not brings_soc(lab) else "") + "\n./lab guide                # personas, entry points and exercises, with this VM's addresses\n./lab test\n./lab down\n```",
        *(["## Requires", f"`./lab up {lab}` starts {listed(sorted(stands_on(folder)))} first. `./lab test` runs the checks of {'both labs' if len(stands_on(folder)) == 1 else 'all these labs'}, and `./lab test {lab}` runs this lab's checks only.",
           table(["Lab", "Interface", "Purpose"], [[named([x]), ", ".join(calls(folder, owners()).get(x, ())), why] for x, why in under.items()])] if under else []),
        *(["## Required by", "These labs require this one, and `./lab up` starts it for them:",
           table(["Lab", "Interface", "Purpose"], [[named([p]), ", ".join(calls(folder.parent / p, owners()).get(lab, ())), needs_labs(folder.parent / p)[lab]] for p in over])] if over else []),
        "## Personas",
        "The personas are shared across all labs. In this lab they have the following rights when you sign in:",
        table(["Persona", "Role", "Sign in", "Rights in this lab"], [[CAST[p["who"]]["full"], CAST[p["who"]]["role"], f"`./lab as {p['who']}`", p["may"]] for p in guide["people"]]),
        "## Entry points",
        "`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.",
        table(["Entry point", "Address", "Description"], [[e["name"], "`{}`{}{}".format(*fill(e["at"], generic).partition(", ")), e["about"]] for e in guide["entryPoints"]]),   # `soc`, on the desks of …
        "## Exercises",
        table(["Command", "Expected result"], [["`{}`".format(t["run"].replace("{lab}", generic["lab"])), t["expect"]] for t in guide["try"]]),
        *(f"With this lab up, {named([p])} gives another answer to: {'; '.join(titles)}." for p, titles in guide.get("changes", {}).items()),
        *(f"This lab also refuses the event of a scenario in {named([p])}: `{'`, `'.join(scenes)}`. `./lab play` checks the refusal while both labs are up." for p, scenes in guide.get("prevents", {}).items()),
        "## Products",
        "The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.",
        table(["Product", "What it does in the labs", "Licence"], [[f"[{p['name']}]({p['source']})" if "source" in p else p["name"], p["does"], p["licence"]] for p in products() if lab in p["tried_in"]]),
    ]
    if (folder / "connections.json").exists():
        parts += ["## Network connections",
                  "The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.",
                  table(["Source", "Destination", "Port", "Purpose"], [[f"`{c['host']}`" if "host" in c else ZONES[c["from"]], f"`{c['to']}`" if "to" in c else "Nothing", str(c.get("port", "")), c["why"]] for c in read("connections.json")])]
    if lab in names_of():
        parts += ["## Addresses", table(["Address", "Name", "Service"], names_of()[lab])]
    if soc:
        parts += ["## Attacks and detections",
                  (f"[The virtual SOC](../../soc/) comes with this lab." if brings_soc(lab) else f"`./lab up {lab} --with soc` adds [the virtual SOC](../../soc/).") + " `./lab detect` runs each attack and measures the time to detection.",
                  table(["Detection rule", "Log source", "Folder in `detections/`"], soc)]
    for scene in sorted(folder.glob("scenarios/*/event.json")):
        name, sides = scene.parent.name, {side: json.loads((scene.parent / f"{side}.json").read_text()) for side in ("event", "defence")}
        threats = [r["description"] for r in sides["event"]["external_references"] if "external_id" in r]
        parts += [f"## Scenario: {name}", f"{sides['event']['description']} {sides['defence']['description']}",
                  f"{'It plays a threat' if len(threats) == 1 else 'It plays these threats'} of the pattern: {'. '.join(threats)}. The event is a {sides['event']['labels'][2]}.",
                  f"`./lab play {name}` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play {name} event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.",
                  f"`./lab play {name} --without-response` plays the event alone. The proof has to fail then, or it would show nothing.",
                  last_rounds(lab, name),
                  *([f"The same event can have different reasons behind it. The records hold the reason, and the right response depends on it. `./lab play {name} --story {list(told)[-1]}` picks one, and the first in the table plays when you name none. Reading the table before you play the response yourself gives the answer away.",
                     table(["Back story", "What happened", "The right end of the response"], [[f"`{one}`", says["about"], says["right"]] for one, says in told.items()])] if (told := play.stories(scene.parent)) else []),
                  f"Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/{name}/event.json) and [`defence.json`](scenarios/{name}/defence.json)."]
        for side, book in sides.items():
            parts += [table([f"Step of the {'event' if side == 'event' else 'response'}", "Persona", "Purpose", "Pattern step", "Measured"],
                            [[s["name"], "The lab itself" if play.target(book, s) == play.OF_THE_LAB else f"`{play.target(book, s)}`", s["description"], ", ".join(r["description"] for r in s.get("external_references", []) if r["name"].startswith("OSA SP")),
                              ", ".join({"begins": "The clock starts", "alert": "Time to the alert", "fits": "Does this playbook fit?", "contained": "Time to containment", "normal": "Time to normal work", "proof": "Proof"}[m] for m in play.marks(s))] for _, s in play.order(book) if s["type"] == "action"])]
        parts += ["Possible outcomes of the response:", "\n".join(f"- {s['name']}. {s['description']}" for _, s in play.order(sides["defence"]) if s["type"] == "end")]
    for scene in sorted(folder.glob("scenarios/*/attack.json")):
        name, sides = scene.parent.name, {side: json.loads((scene.parent / f"{side}.json").read_text()) for side in ("attack", "defence")}
        parts += [f"## Scenario: {name}", f"{sides['attack']['description']} {sides['defence']['description']}",
                  f"`./lab play {name}` plays both sides at once. Start the lab with `./lab up {lab} --with soc` first, without SP-031, which loads its own detection rules. Name one side, `attack` or `defence`, to play the other yourself. Add `--by-hand` to read the steps with their commands.",
                  last_rounds(lab, name),
                  f"Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`attack.json`](scenarios/{name}/attack.json) and [`defence.json`](scenarios/{name}/defence.json). [`attack-flow.json`](scenarios/{name}/attack-flow.json) is the attack as a story, for the [Attack Flow Builder](https://center-for-threat-informed-defense.github.io/attack-flow/ui/)."]
        for side, book in sides.items():
            steps = [(s, f"`{play.target(book, s)}`" + (f", {at}" if (at := play.where(book, s)) != play.target(book, s) else "")) for _, s in play.order(book) if s["type"] == "action"]
            parts += [table([f"Step of the {side}", "Persona and location", "Purpose", "ATT&CK technique" if side == "attack" else "Pattern step"],
                            [[s["name"], at, s["description"], ", ".join(f"[{r['external_id']}]({r['url']}) {r['description']}" for r in s["external_references"] if r["name"] == "MITRE ATT&CK") if side == "attack"
                              else ", ".join(dict.fromkeys(r["description"] for r in s["external_references"] if r["name"].startswith("OSA")))] for s, at in steps]),
                      f"Possible outcomes of the {side}:", "\n".join(f"- {s['name']}. {s['description']}" for _, s in play.order(book) if s["type"] == "end")]
    for pair in sorted(folder.glob("with/*/results.json")):
        other, both = pair.parent.name, json.loads(pair.read_text())
        steps = list(dict.fromkeys(c["step"] for c in both["checks"]))
        parts += [f"## Together with {other}", f"`./lab up {other} {lab}` puts both on one network. {json.loads((pair.parent / 'about.json').read_text())['builds']}",
                  f"The last run was on {both['when']}: {both['passed']} of {len(both['checks'])} checks passed.",
                  table(["Control", "Checks"], [[s, ". ".join(sentence(c["test"]) for c in both["checks"] if c["step"] == s)] for s in steps])]
    parts += ["## Test coverage",
              f"The last run was on {last['when']}: {last['passed']} of {last['checks']} checks passed. Of the pattern's {len(last['steps'])} steps, {sum(s['tested'] == 'in full' for s in last['steps'])} are tested in full and {sum(s['tested'] == 'in part' for s in last['steps'])} in part. \"In full\" means that every part of the step's test ran against real software. `results.json` lists every check.",
              table(["Pattern step", "Coverage", "Outstanding"], [[s["step"], s["tested"], s["waits"]] for s in last["steps"]])]
    if guide.get("notes"):
        parts += ["## Notes", "\n".join(f"- {n}" for n in guide["notes"])]
    return "\n\n".join(parts) + "\n"


def readme(check_only):
    folders, stale = sorted(p.parent for p in (ROOT / "labs").glob("*/guide.json")), []
    if bare := [f.name for f in folders if not (f / "nodes.json").exists() and not (f / "tools.txt").exists()]:
        sys.exit(f"without a tools.txt, the install fetches everything that a cluster needs: {', '.join(bare)}")
    rows = []
    for f in folders:
        title, last = json.loads((f / "guide.json").read_text())["title"], json.loads((f / "results.json").read_text())
        about, scenes = json.loads((f / "about.json").read_text()), len([*f.glob("scenarios/*/defence.json")])
        rows.append([f"[{f.name} {title}](labs/{f.name}/)", ", ".join(about["software"]), f"{last['passed']} of {last['checks']}", str(scenes or ""), about["needs"]["memory"]])
    main, how, pages = ROOT / "README.md", ROOT / "base/README.md", {}
    for path, place, text in ((main, "labs", table(["Lab", "Products", "Checks passed", "Scenarios", "VM memory"], rows)), (how, "together", together()), (how, "memory", memory_table())):
        pages[path], n = re.subn(rf"(<!-- {place} -->\n).*?(<!-- end -->)", lambda m: m[1] + "\n" + text + "\n\n" + m[2], pages.get(path) or path.read_text(), flags=re.S)
        if n != 1:
            sys.exit(f"{path.relative_to(ROOT)} has no place for: {place}")
    flows = [(p.with_name("attack-flow.json"), flow.flow(json.loads(p.read_text()))) for f in folders for p in sorted(f.glob("scenarios/*/attack.json"))]
    for path, text in [*pages.items()] + [(f / "README.md", page(f)) for f in folders] + flows:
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
    if what == "together":
        sys.exit(ran_together(sys.argv[2:]))
    if what == "memory":
        sys.exit(memory(sys.argv[2:]))
    lab = sys.argv[2]
    guide = json.loads((ROOT / "labs" / lab / "guide.json").read_text())
    sys.exit({"show": lambda: show(lab, guide), "logins": lambda: logins(guide), "stolen": lambda: logins(guide, True), "check": lambda: check(lab, guide), "desk": lambda: desk(guide, sys.argv[3])}[what]())
