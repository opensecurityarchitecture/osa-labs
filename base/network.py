#!/usr/bin/env python3
"""
The lab network: one zone for each kind of system, the same in every lab, and one firewall between them.

    network.py up SP-057 [SP-0NN ...]   make the zones those labs use, and open the connections they list
    network.py join SP-059             give the machines of that lab's cluster their places, while the cluster starts
    network.py show                     the open connections, and how often each was used
    network.py cut north                cut a zone, or one machine by its name, off from all others. What stands inside the zone goes on
    network.py mend north               join it again
    network.py down                     take it all away

A lab lists each connection it needs in connections.json, with the reason. Everything else between two zones is closed, over IPv4 and IPv6.
A lab with a managed.json has machines whose traffic SP-017's policy manager decides. Until it has loaded an approved rule, all of it is dropped.
A lab with "two firewalls" in its managed.json puts a second one between the outside and the first, with rules of its own. The small zone `edge` joins them.
A zone has no way out to the internet, and no way to this machine. box.py tests that. LAB_NET changes 10.77 when it clashes with a network of yours.
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("LAB_HOME", Path.home() / ".osa-labs"))
NET = os.environ.get("LAB_NET", "10.77")
ZONES = {"outside": "203.0.113", **{zone: f"{NET}.{n}" for zone, n in dict(
    dmz=10, apps=20, data=30, shared=40, admin=50, security=60, users=70, cards=80, recovery=90, build=100, old=110, edge=120, north=130, south=140, third=150, backup=160, clean=170, assist=180, response=190, agents=200).items()}}
NUMBER = {zone: "203" if zone == "outside" else net.rsplit(".", 1)[1] for zone, net in ZONES.items()}   # in IPv6, the zone 10.77.20 is fd77:0:0:20
LISTED = [line.split()[:3] for line in (ROOT / "base/names.txt").read_text().splitlines() if line and not line.startswith("#")]
NAMES = {name: (zone, f"{ZONES[zone]}.{last}") for zone, last, name in LISTED}
if twice := sorted({name for _, _, name in LISTED if sum(name == other for _, _, other in LISTED) > 1}):
    sys.exit(f"base/names.txt gives two addresses to {', '.join(twice)}")
IMAGE = next(line for line in (ROOT / "base/images.txt").read_text().splitlines() if line.startswith("python:"))
FIREWALL, OUTER = "osa-firewall", "osa-outer"


def six(name):
    zone, address = NAMES[name]
    return f"fd77:0:0:{NUMBER[zone]}::{address.rsplit('.', 1)[1]}"


def run(*args, stdin=None, fine=False):
    out = subprocess.run(args, input=stdin, capture_output=True, text=True)
    if out.returncode and not fine:
        sys.exit(f"{' '.join(args[:4])}: {out.stderr.strip()[:300]}")
    return out.stdout.strip()


def inside(*args, stdin=None, fine=False, wall=FIREWALL):
    """Runs a command of this machine in the firewall's own network, so the firewall itself needs no rights and no tools."""
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", wall)
    return run("sudo", "nsenter", "-t", pid, "-n", *args, stdin=stdin, fine=fine)


def up(labs):
    wanted = [dict(c, lab=lab) for lab in labs for c in json.loads((ROOT / "labs" / lab / "connections.json").read_text())]
    managed = [json.loads(file.read_text()) for lab in labs if (file := ROOT / "labs" / lab / "managed.json").exists()]
    # An entry without a "to" makes a zone that reaches nothing: the place to try a door from the wrong side
    zones = {z for c in wanted for z in ((c["from"], NAMES[c["to"]][0]) if "to" in c else (c["from"],))} | {NAMES[name][0] for m in managed for name in m["machines"]}
    two = any(m.get("two firewalls") for m in managed)
    zones = sorted(zones | ({"outside", "edge"} if two else set()), key=list(ZONES).index)
    there = run("docker", "network", "ls", "--filter", "label=osa.lab/zone", "--format", "{{.Name}}").split()
    for zone in zones:
        if f"osa-{zone}" not in there:
            # .1 is the firewall, and Docker gives it to each container as its way out. .2 to .127 are given out by hand,
            # .128 to .191 by Docker. This machine has no address in a zone.
            run("docker", "network", "create", "--subnet", f"{ZONES[zone]}.0/24", "--ip-range", f"{ZONES[zone]}.128/26", "--gateway", f"{ZONES[zone]}.1",
                "--ipv6", "--subnet", f"fd77:0:0:{NUMBER[zone]}::/64", "--ip-range", f"fd77:0:0:{NUMBER[zone]}:1::/80", "--gateway", f"fd77:0:0:{NUMBER[zone]}::1",
                "--label", f"osa.lab/zone={zone}", "-o", "com.docker.network.bridge.inhibit_ipv4=true", "-o", "com.docker.network.bridge.enable_ip_masquerade=false", f"osa-{zone}")
        number = run("docker", "network", "inspect", "-f", "{{slice .Id 0 12}}", f"osa-{zone}")
        run("sudo", "sysctl", "-qw", f"net.ipv6.conf.br-{number}.disable_ipv6=1")   # Docker leaves this machine an IPv6 address there, and it has to have none
    folder = HOME / "network"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "hosts").write_text("127.0.0.1 localhost\n" + "".join(f"{address} {name}\n" for name, (_, address) in NAMES.items()))
    (folder / "addresses.json").write_text(json.dumps({"zones": {z: [f"{net}.0/24", f"fd77:0:0:{NUMBER[z]}::/64"] for z, net in ZONES.items()}, "machines": {name: [NAMES[name][1], six(name)] for name in NAMES}}, indent=1) + "\n")
    machines = [name for m in managed for name in m["machines"]]
    if two:
        run("docker", "network", "disconnect", "osa-outside", FIREWALL, fine=True)   # from now on the second firewall stands there
        firewall(OUTER, ["outside", "edge"], rules([c for c in wanted if "to" in c and "outside" in ends(c) or c.get("to") == "outer-firewall.osa.test"], machines, at={"edge"}))
        firewall(FIREWALL, [z for z in zones if z != "outside"], rules(wanted, machines, at=set(zones) - {"outside", "edge"}))
        outside, edge = ZONES["outside"], ZONES["edge"]
        for wall, there, way in ((FIREWALL, (f"{outside}.0/24", f"fd77:0:0:{NUMBER['outside']}::/64"), 1), (OUTER, (f"{NET}.0.0/16", "fd77::/48"), 3)):
            inside("ip", "route", "replace", there[0], "via", f"{edge}.{way}", wall=wall)
            inside("ip", "-6", "route", "replace", there[1], "via", f"fd77:0:0:{NUMBER['edge']}::{way}", wall=wall)
    else:
        firewall(FIREWALL, zones, rules(wanted, machines, at=set(zones)))
    peers(sorted({zone for m in managed for zone in m["no peers"]}))
    whole()
    print(f"the lab network is up: {', '.join(zones)}, with {sum("to" in c for c in wanted)} open connections")


def ends(connection):
    return connection["from"], NAMES[connection["to"]][0]


def inmates(wall):
    """Removes the programs that sit in the network of an older firewall than the one that runs now. They can't reach the new one, and their lab makes them again."""
    ask = "{{.Id}} {{.Name}} {{.State.Running}} {{.State.StartedAt}} {{.HostConfig.NetworkMode}}"
    everybody = {ident: rest for ident, *rest in (x.split() for x in run("docker", "inspect", "-f", ask, *run("docker", "ps", "-aq").split()).splitlines())}
    for ident, (name, _, began, mode) in everybody.items():
        kind, _, host = mode.partition(":")
        if kind == "container" and name.startswith("/osa-"):   # only the lab's own
            there = everybody.get(host)
            if not there or there[0] == f"/{wall}" and began < there[2]:
                run("docker", "rm", "-f", ident)


def firewall(wall, zones, text):
    """A container that holds the first address of each zone and passes on what its rules name. On the edge the outer firewall has the first address, and the inner one the third."""
    at = {zone: 3 if (wall, zone) == (FIREWALL, "edge") else 1 for zone in zones}
    if run("docker", "inspect", "-f", "{{.State.Running}}", wall, fine=True) != "true":
        run("docker", "rm", "-f", wall, fine=True)
        run("docker", "run", "-d", "--name", wall, "--network", f"osa-{zones[0]}", "--ip", f"{ZONES[zones[0]]}.{at[zones[0]] + 1}", "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.forwarding=1",
            "--dns", "127.0.0.1", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--init", IMAGE, "sleep", "infinity")
    inmates(wall)
    joined = json.loads(run("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", wall))
    for zone in zones:
        if f"osa-{zone}" not in joined:
            run("docker", "network", "connect", "--ip", f"{ZONES[zone]}.{at[zone] + 1}", f"osa-{zone}", wall)
    inside("nft", "-f", "-", stdin=text, wall=wall)  # the rules first, so that nothing passes before they stand
    for link in json.loads(inside("ip", "-j", "-4", "addr", wall=wall)):
        for net, last in [a["local"].rsplit(".", 1) for a in link["addr_info"]]:
            zone = next((z for z, there in ZONES.items() if there == net), None)
            if zone in at and int(last) == at[zone] + 1:   # Docker keeps the first address for itself, so it's added here
                inside("ip", "addr", "replace", f"{net}.{at[zone]}/24", "dev", link["ifname"], wall=wall)
                inside("ip", "-6", "addr", "replace", f"fd77:0:0:{NUMBER[zone]}::{at[zone]}/64", "dev", link["ifname"], "nodad", wall=wall)
    for family in ("-4", "-6"):
        inside("ip", family, "route", "del", "default", fine=True, wall=wall)


def peers(zones):
    """In these zones a machine reaches the firewall and none of its neighbours, as on a switch with protected ports. It holds for every machine that joins later."""
    run("sudo", "nft", "delete", "table", "bridge", "osa_peers", fine=True)
    lines = []
    for zone in zones:
        number = run("docker", "network", "inspect", "-f", "{{slice .Id 0 12}}", f"osa-{zone}")
        inner = next(link["link_index"] for link in json.loads(inside("ip", "-j", "addr")) for a in link["addr_info"] if a["local"] == f"{ZONES[zone]}.1")
        port = next(link["ifname"] for link in json.loads(run("ip", "-j", "link")) if link["ifindex"] == inner)
        lines += [f'  meta ibrname "br-{number}" iifname != "{port}" oifname != "{port}" counter drop comment "between neighbours in {zone}"']
    if lines:
        run("sudo", "nft", "-f", "-", stdin="table bridge osa_peers {\n chain forward {\n  type filter hook forward priority 0; policy accept;\n" + "\n".join(lines) + "\n }\n}\n")


def rules(wanted, managed=(), at=()):
    """What a firewall lets through. `at` names the zones where it holds the first address, so a connection to that address ends on the firewall itself."""
    wanted = [c for c in wanted if "to" in c]
    lines = [f'ip saddr {NAMES[c["host"]][1] if "host" in c else ZONES[c["from"]] + ".0/24"} ip daddr {NAMES[c["to"]][1]} tcp dport {c["port"]} counter accept comment "{c.get("host", c["from"])} to {c["to"]}:{c["port"]}"' for c in wanted if "to" in c]
    # As in many organisations, ping passes between the server zones and is dropped from outside and from the users' zone. Error messages that belong to a connection always pass
    pairs = dict.fromkeys((c.get("host", c["from"]), NAMES[c["host"]][1] if "host" in c else ZONES[c["from"]] + ".0/24", c["to"]) for c in wanted if "to" in c and c["from"] not in ("outside", "users"))
    lines += [f'ip saddr {source} ip daddr {NAMES[to][1]} icmp type echo-request counter accept comment "{who} to {to}: ping"' for who, source, to in pairs]
    # A machine that is cut off comes before the open connections, so those end as well. The isolation controls sit on the firewall itself, and still reach the machine
    own = [f'ip saddr {NAMES[c["host"]][1] if "host" in c else ZONES[c["from"]] + ".0/24"} ip daddr {NAMES[c["to"]][1]} tcp dport {c["port"]} counter accept comment "{c.get("host", c["from"])} to {c["to"]}:{c["port"]}"' for c in wanted if NAMES[c["to"]][1].endswith(".1") and NAMES[c["to"]][0] in at]
    chosen = [f"  {family} {side} @{name} jump managed" for family, name in (("ip", "managed"), ("ip6", "managed6")) for side in ("saddr", "daddr")] if managed else []
    sets = [f" set managed {{ type ipv4_addr; elements = {{ {', '.join(NAMES[n][1] for n in managed)} }} }}", f" set managed6 {{ type ipv6_addr; elements = {{ {', '.join(map(six, managed))} }} }}",
            ' chain managed {\n  counter drop comment "no approved rules yet"\n }'] if managed else []
    return "\n".join((
        "table inet lab", "delete table inet lab", "table inet lab {", " set isolated { type ipv4_addr; }", *sets,
        " chain forward {", "  type filter hook forward priority 0; policy drop;",
        '  ip saddr @isolated counter drop comment "from a machine that is cut off"', '  ip daddr @isolated counter drop comment "to a machine that is cut off"', *chosen,
        "  ct state established,related accept", *(f"  {line}" for line in lines), '  counter comment "refused"', " }",
        " chain input {", "  type filter hook input priority 0; policy drop;", "  ct state established,related accept",
        "  icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept", *(f"  {line}" for line in own), " }", "}", ""))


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


def walls():
    """The firewalls that run, from the inside out."""
    return [wall for wall in (FIREWALL, OUTER) if run("docker", "inspect", "-f", "{{.State.Running}}", wall, fine=True) == "true"]


def show():
    there = walls()
    for wall in there:
        if len(there) > 1:
            print(f"{'the inner firewall' if wall == FIREWALL else 'the outer firewall'}")
        for rule in (r["rule"] for r in json.loads(inside("nft", "-j", "list", "table", "inet", "lab", wall=wall))["nftables"] if "comment" in r.get("rule", {})):
            used = next(e["counter"]["packets"] for e in rule["expr"] if "counter" in e)
            print(f"{used:>7}  {rule['comment']}")


def cut(place, mend=False):
    """A site without power looks the same from outside as one without a network. This is the second: the zone's own machines still run and reach each other."""
    if place not in ZONES and place not in NAMES:
        sys.exit(f"there's no zone or machine called {place}")
    table = f"cut_{re.sub(r'[^a-z0-9]', '_', place)}"
    if mend:
        inside("nft", "delete", "table", "inet", table, fine=True)
        return print(f"{place} is joined to the others again")
    four, more = (f"{ZONES[place]}.0/24", f"fd77:0:0:{NUMBER[place]}::/64") if place in ZONES else (NAMES[place][1], six(place))
    drops = [f"  {family} {side} {where} counter drop" for family, where in (("ip", four), ("ip6", more)) for side in ("saddr", "daddr")]
    inside("nft", "-f", "-", stdin="\n".join((f"table inet {table}", f"delete table inet {table}", f"table inet {table} {{", " chain forward {", "  type filter hook forward priority -10; policy accept;", *drops, " }", "}", "")))
    print(f"{place} is cut off from the others")


def whole():
    """`lab up` repairs what is up, so it joins every zone again."""
    for table in (t["table"]["name"] for t in json.loads(inside("nft", "-j", "list", "tables") or "{}").get("nftables", []) if "table" in t):
        if table.startswith("cut_"):
            inside("nft", "delete", "table", "inet", table, fine=True)


def down():
    run("docker", "rm", "-f", FIREWALL, OUTER, fine=True)
    run("sudo", "nft", "delete", "table", "bridge", "osa_peers", fine=True)
    for desk in run("docker", "ps", "-aq", "--filter", "label=osa.lab/desk").split():
        run("docker", "rm", "-f", desk, fine=True)
    for name in run("docker", "network", "ls", "--filter", "label=osa.lab/zone", "--format", "{{.Name}}").split():
        # A desk that somebody left open would keep its address, and the next lab would trip over it. What Compose runs is Compose's to end
        there = run("docker", "ps", "-a", "--filter", f"network={name}", "--format", '{{.ID}} {{.Label "com.docker.compose.project"}}')
        for desk in [line.split()[0] for line in there.splitlines() if len(line.split()) == 1]:
            run("docker", "rm", "-f", desk, fine=True)
        run("docker", "network", "rm", name, fine=True)


if __name__ == "__main__":
    {"up": lambda: up(sys.argv[2:]), "join": lambda: join(sys.argv[2]), "show": show, "cut": lambda: cut(sys.argv[2]), "mend": lambda: cut(sys.argv[2], mend=True), "down": down}[sys.argv[1]]()
