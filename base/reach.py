#!/usr/bin/env python3
"""
What a machine that nobody knows can reach, from each zone of the lab network.

    ./lab reach                 from every zone that is up
    ./lab reach users dmz       from these alone

An unknown machine stands in each zone for a moment. It tries every port that a machine of the labs listens on, and the ports attackers ask for first.
Each answer is compared with the register of what is open: connections.json, and for the machines behind SP-017's policy manager the approved rules. Two things are findings: a way through that the register doesn't have, and a
connection of the register that the firewall drops.
"""

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from network import FIREWALL, HOME, NAMES, NUMBER, OUTER, ROOT, ZONES, run

APPROVED = "an approved rule"   # of SP-017's policy manager, which names both ends and holds for IPv6 as well
USUAL = [22, 23, 53, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 5985, 6443, 8080, 8443, 9200, 10250]
TRY = """
import json, socket, sys
from concurrent.futures import ThreadPoolExecutor
def one(target):
    name, address, port = target
    try:
        with socket.create_connection((address, port), 1.5):
            return [name, port, "open"]
    except ConnectionRefusedError:
        return [name, port, "refused"]
    except OSError:
        return [name, port, "dropped"]
with ThreadPoolExecutor(400) as pool:
    print(json.dumps(list(pool.map(one, json.load(sys.stdin)))))
"""


def zones_up():
    there = run("docker", "network", "ls", "--filter", "label=osa.lab/zone", "--format", "{{.Name}}").split()
    return [z for z in ZONES if f"osa-{z}" in there]


def machines():
    """Each named machine that runs now, with its addresses, IPv4 first, and the ports it listens on. The firewall's own programs count as well."""
    ids = run("docker", "ps", "-q", "--no-trunc", "--filter", "name=osa-").split()
    found, by_address = {}, {address: name for name, (_, address) in NAMES.items()}
    if not ids:
        return found
    for box in json.loads(run("docker", "inspect", *ids)):
        held = [(n["IPAddress"], n["GlobalIPv6Address"]) for n in box["NetworkSettings"]["Networks"].values()]
        if box["Name"] == f"/{FIREWALL}":
            held = [(f"{ZONES[z]}.1", f"fd77:0:0:{NUMBER[z]}::1") for z in zones_up() if z != "edge"]
        elif box["Name"] == f"/{OUTER}":
            held = [(f"{ZONES['edge']}.1", f"fd77:0:0:{NUMBER['edge']}::1")]
        names = [(by_address[a], (a, b)) for a, b in held if a in by_address]
        if names:
            heard = run("sudo", "nsenter", "-t", str(box["State"]["Pid"]), "-n", "ss", "-ltnH").splitlines()
            ports = {int(line.split()[3].rsplit(":", 1)[1]) for line in heard if not line.split()[3].startswith(("127.", "[::1]"))}
            for name, both in names:
                found.setdefault(name, (both, set()))[1].update(ports)
    return found


def attempt(zone, targets):
    out = subprocess.run(["docker", "run", "--rm", "-i", "--network", f"osa-{zone}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--read-only", "-u", "65534",
                          os.environ["LAB_PYTHON"], "python", "-c", TRY], input=json.dumps(targets), capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"the machine in the {zone} zone failed: {out.stderr.strip()[-300:]}")
    return json.loads(out.stdout)


def main(chosen):
    up = zones_up()
    if wrong := [z for z in chosen if z not in up]:
        sys.exit(f"No such zone is up: {', '.join(wrong)}. These are: {', '.join(up) or 'none. Start a lab first'}")
    labs = (HOME / "current").read_text().split()
    register, watching, later = {}, set(), set()
    for lab in labs:
        for c in json.loads((ROOT / "labs" / lab / "connections.json").read_text()):
            if "to" in c and "host" not in c:   # an entry with a host is for that one machine, so an unknown one has to be turned away
                register[c["from"], c["to"], c["port"]] = lab
                later |= {(c["from"], c["to"], c["port"])} if "opens" in c else set()   # closed until somebody releases the service
    if (file := HOME / "evidence/sp-017/approved.json").exists() and "SP-017" in labs:
        rules = json.loads(file.read_text())
        now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        for zone in rules["zones"].values():
            register.update({(r["from"], f"{r['to']}.osa.test", r["port"]): APPROVED for r in zone["rules"] if r["ends"] > now})
            watching |= {f"{name}.osa.test" for name, m in rules["plan"]["machines"].items() if zone["mode"] == "log" and m["zone"] == zone["zone"]}
    there = machines()
    targets = [(name if n == 0 else f"{name} (IPv6)", address, port) for name, (both, ports) in there.items() for n, address in enumerate(both) if address for port in sorted({*ports, *USUAL})]
    zone_of = {name + end: NAMES[name][0] for name in there for end in ("", " (IPv6)")}
    on_the_way = {name + end for name, (both, _) in there.items() for end in ("", " (IPv6)") if both[0].endswith(".1")}   # the firewall itself, which every zone meets
    with ThreadPoolExecutor(12) as pool:
        answers = dict(zip(chosen or up, pool.map(lambda z: attempt(z, targets), chosen or up)))
    rows, findings = [], []
    for zone, got in answers.items():
        across = [(n, p, a) for n, p, a in got if zone_of[n] != zone or n in on_the_way]
        beside = {n.removesuffix(" (IPv6)") for n, p, a in got if a == "open" and zone_of[n] == zone and n not in on_the_way}
        for name, port, answer in across:
            known = register.get((zone, name.removesuffix(" (IPv6)"), port))
            if name.removesuffix(" (IPv6)") in watching:
                continue   # a zone that only logs lets everything in
            if known != APPROVED and name.endswith(" (IPv6)"):
                known = None   # the other labs open their connections over IPv4 alone
            if answer != "dropped" and not known:
                findings.append(f"from {zone}, {name} port {port} is {'open' if answer == 'open' else 'let through by the firewall, and nothing listens'}. The register has no such connection")
            if answer == "dropped" and known and (zone, name.removesuffix(" (IPv6)"), port) not in later:
                findings.append(f"from {zone}, {name} port {port} is dropped, and {'its approved rule' if known == APPROVED else known + "'s register"} says it's open")
        rows.append({"from": zone, "tried": len(across), "open": sorted({f"{n.removesuffix(' (IPv6)')}:{p}" for n, p, a in across if a == "open"}), "in its own zone": sorted(beside)})
    file = HOME / "evidence" / "reach.json"
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps({"when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "labs": labs, "rows": rows, "findings": findings}, indent=1) + "\n")
    print(f"An unknown machine in each zone tried {len(targets)} ports on {len(there)} machines, over IPv4 and IPv6.\n")
    for row in rows:
        ways = ", ".join(o.replace(".osa.test", "") for o in row["open"]) or "nothing"
        print(f"  {row['from']:9} {len(row['open']):>3} open of {row['tried']}: {ways}")
        if row["in its own zone"]:
            print(f"  {'':9} and in its own zone, where no firewall stands between: {', '.join(n.replace('.osa.test', '') for n in row['in its own zone'])}")
    if watching:
        print(f"\n  Rules that only log so far, so these are open to everybody: {', '.join(sorted(n.removesuffix('.osa.test') for n in watching))}")
    print("\n" + ("\n".join(f"FINDING  {f}" for f in findings) or "The network is what the register says."))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
