#!/usr/bin/env python3
"""
The lab network: one zone for each kind of system, the same in every lab, and one firewall between them.

    network.py up SP-057 [SP-0NN ...]   make the zones those labs use, and open the connections they list
    network.py join SP-059             give the machines of that lab's cluster their places, while the cluster starts
    network.py show                     the open connections, and how often each was used
    network.py down                     take it all away

A lab lists each connection it needs in connections.json, with the reason. Everything else between two zones is closed.
A zone has no way out to the internet, and no way to this machine. LAB_NET changes 10.77 when it clashes with a network of yours.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("LAB_HOME", Path.home() / ".osa-labs"))
NET = os.environ.get("LAB_NET", "10.77")
ZONES = {"outside": "203.0.113", **{zone: f"{NET}.{n}" for zone, n in dict(
    dmz=10, apps=20, data=30, shared=40, admin=50, security=60, users=70, cards=80, recovery=90, build=100, old=110).items()}}
NAMES = {name: (zone, f"{ZONES[zone]}.{last}") for zone, last, name in (
    line.split()[:3] for line in (ROOT / "base/names.txt").read_text().splitlines() if line and not line.startswith("#"))}
IMAGE = next(line for line in (ROOT / "base/images.txt").read_text().splitlines() if line.startswith("python:"))
FIREWALL = "osa-firewall"


def run(*args, stdin=None, fine=False):
    out = subprocess.run(args, input=stdin, capture_output=True, text=True)
    if out.returncode and not fine:
        sys.exit(f"{' '.join(args[:4])}: {out.stderr.strip()[:300]}")
    return out.stdout.strip()


def inside(*args, stdin=None, fine=False):
    """Runs a command of this machine in the firewall's own network, so the firewall itself needs no rights and no tools."""
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", FIREWALL)
    return run("sudo", "nsenter", "-t", pid, "-n", *args, stdin=stdin, fine=fine)


def up(labs):
    wanted = [dict(c, lab=lab) for lab in labs for c in json.loads((ROOT / "labs" / lab / "connections.json").read_text())]
    # An entry without a "to" makes a zone that reaches nothing: the place to try a door from the wrong side
    zones = sorted({z for c in wanted for z in ((c["from"], NAMES[c["to"]][0]) if "to" in c else (c["from"],))}, key=list(ZONES).index)
    there = run("docker", "network", "ls", "--filter", "label=osa.lab/zone", "--format", "{{.Name}}").split()
    for zone in zones:
        if f"osa-{zone}" not in there:
            # .1 is the firewall, and Docker gives it to each container as its way out. .2 to .127 are given out by hand,
            # .128 to .191 by Docker. This machine has no address in a zone.
            run("docker", "network", "create", "--subnet", f"{ZONES[zone]}.0/24", "--ip-range", f"{ZONES[zone]}.128/26", "--gateway", f"{ZONES[zone]}.1",
                "--label", f"osa.lab/zone={zone}", "-o", "com.docker.network.bridge.inhibit_ipv4=true", "-o", "com.docker.network.bridge.enable_ip_masquerade=false", f"osa-{zone}")
    folder = HOME / "network"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "hosts").write_text("127.0.0.1 localhost\n" + "".join(f"{address} {name}\n" for name, (_, address) in NAMES.items()))
    if run("docker", "inspect", "-f", "{{.State.Running}}", FIREWALL, fine=True) != "true":
        run("docker", "rm", "-f", FIREWALL, fine=True)
        run("docker", "run", "-d", "--name", FIREWALL, "--network", f"osa-{zones[0]}", "--ip", f"{ZONES[zones[0]]}.2", "--sysctl", "net.ipv4.ip_forward=1",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--init", IMAGE, "sleep", "infinity")
    joined = json.loads(run("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", FIREWALL))
    for zone in zones:
        if f"osa-{zone}" not in joined:
            run("docker", "network", "connect", "--ip", f"{ZONES[zone]}.2", f"osa-{zone}", FIREWALL)
    inside("nft", "-f", "-", stdin=rules(wanted))  # the rules first, so that nothing passes before they stand
    for link in json.loads(inside("ip", "-j", "-4", "addr")):
        for local in [a["local"] for a in link["addr_info"] if a["local"].endswith(".2")]:
            inside("ip", "addr", "replace", f"{local.rsplit('.', 1)[0]}.1/24", "dev", link["ifname"])
    inside("ip", "route", "del", "default", fine=True)
    print(f"the lab network is up: {', '.join(zones)}, with {sum("to" in c for c in wanted)} open connections")


def rules(wanted):
    lines = [f'ip saddr {NAMES[c["host"]][1] if "host" in c else ZONES[c["from"]] + ".0/24"} ip daddr {NAMES[c["to"]][1]} tcp dport {c["port"]} counter accept comment "{c.get("host", c["from"])} to {c["to"]}:{c["port"]}"' for c in wanted if "to" in c]
    # As in many organisations, ping passes between the server zones and is dropped from outside and from the users' zone. Error messages that belong to a connection always pass
    pairs = dict.fromkeys((c.get("host", c["from"]), NAMES[c["host"]][1] if "host" in c else ZONES[c["from"]] + ".0/24", c["to"]) for c in wanted if "to" in c and c["from"] not in ("outside", "users"))
    lines += [f'ip saddr {source} ip daddr {NAMES[to][1]} icmp type echo-request counter accept comment "{who} to {to}: ping"' for who, source, to in pairs]
    # A machine that is cut off comes before the open connections, so those end as well. The isolation controls sit on the firewall itself, and still reach the machine
    own = [f'ip saddr {ZONES[c["from"]]}.0/24 tcp dport {c["port"]} counter accept comment "{c["from"]} to {c["to"]}:{c["port"]}"' for c in wanted if "to" in c and NAMES[c["to"]][1].endswith(".1")]
    return "table inet lab\ndelete table inet lab\ntable inet lab {\n set isolated { type ipv4_addr; }\n chain forward {\n  type filter hook forward priority 0; policy drop;\n" + \
        '  ip saddr @isolated counter drop comment "from a machine that is cut off"\n  ip daddr @isolated counter drop comment "to a machine that is cut off"\n  ct state established,related accept\n  ' + \
        "\n  ".join(lines) + '\n  counter comment "refused"\n }\n chain input {\n  type filter hook input priority 0; policy drop;\n  ct state established,related accept\n  ' + "\n  ".join(own) + "\n }\n}\n"


def join(lab):
    """nodes.json says which machine of a cluster answers to which name. The machines keep a network of their own beside this one."""
    here = run("docker", "network", "ls", "--filter", "label=osa.lab/zone", "--format", "{{.Name}}").split()   # a lab by itself has fewer zones
    waiting = {m: name for m, name in json.loads((ROOT / "labs" / lab / "nodes.json").read_text()).items() if f"osa-{NAMES[name][0]}" in here}
    until = time.time() + 90
    # kind writes each machine's settings first, and stops if a machine has a second address by then
    while time.time() < until and not all(run("docker", "exec", m, "sh", "-c", "test -s /kind/kubeadm.conf && echo yes", fine=True) == "yes" for m in waiting):
        time.sleep(0.1)
    while waiting and time.time() < until:
        for machine, name in list(waiting.items()):
            zone, address = NAMES[name]
            if run("docker", "inspect", "-f", "{{.State.Running}}", machine, fine=True) != "true":
                continue
            run("docker", "network", "connect", "--ip", address, f"osa-{zone}", machine, fine=True)
            pid = run("docker", "inspect", "-f", "{{.State.Pid}}", machine)
            for net in (f"{NET}.0.0/16", f"{ZONES['outside']}.0/24"):
                run("sudo", "nsenter", "-t", pid, "-n", "ip", "route", "replace", net, "via", f"{ZONES[zone]}.1")
            del waiting[machine]
        time.sleep(0.25)
    if waiting:
        sys.exit(f"these machines didn't join the lab network: {', '.join(waiting)}")


def show():
    for rule in (r["rule"] for r in json.loads(inside("nft", "-j", "list", "table", "inet", "lab"))["nftables"] if "comment" in r.get("rule", {})):
        used = next(e["counter"]["packets"] for e in rule["expr"] if "counter" in e)
        print(f"{used:>7}  {rule['comment']}")


def down():
    run("docker", "rm", "-f", FIREWALL, fine=True)
    for name in run("docker", "network", "ls", "--filter", "label=osa.lab/zone", "--format", "{{.Name}}").split():
        # A desk that somebody left open would keep its address, and the next lab would trip over it. What Compose runs is Compose's to end
        there = run("docker", "ps", "-a", "--filter", f"network={name}", "--format", '{{.ID}} {{.Label "com.docker.compose.project"}}')
        for desk in [line.split()[0] for line in there.splitlines() if len(line.split()) == 1]:
            run("docker", "rm", "-f", desk, fine=True)
        run("docker", "network", "rm", name, fine=True)


if __name__ == "__main__":
    {"up": lambda: up(sys.argv[2:]), "join": lambda: join(sys.argv[2]), "show": show, "down": down}[sys.argv[1]]()
