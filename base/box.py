#!/usr/bin/env python3
"""
The box around the lab. Nothing that runs in the lab reaches the internet, your own network or this machine.

    ./lab box                try to get out from every network of the lab, and look at how each container was started
    box.py begin [kind]      make the networks that aren't zones, and let Docker look up names while images are fetched
    box.py close             nothing leaves any more, no lookup either. ./lab up ends with it
    box.py tidy              after ./lab down: take the box away when no network of the lab is left
    ./lab lease [hours]      when the lab stops by itself, or a new number of hours from now

No zone has a way out. Each container that stays asks a name server that leads nowhere. And a rule on this machine drops what comes from a lab network and wants
to leave, and the lookups that Docker would pass on for a container. The rule is there before Docker after a restart, and Docker doesn't start without it.
Before a round, play.py runs the check. If something gets out, or if the check can't run, nothing plays.
"""

import fcntl
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from pathlib import Path

from network import IMAGE, run

NOWHERE = "127.0.0.1"   # inside a container that is the container itself, and no name server listens there
MACHINES = ("osa-control-plane", "osa-worker", "osa-worker2")   # the cluster's machines. A Kubernetes node in a container has to be privileged
DOOR, AGENT = "osa-identity-docker-1", "osa-identity-agent-1"   # the one container with Docker's socket, which has no network, and the one that sees this machine's processes
RIGHTS = {"CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_ADMIN", "NET_BIND_SERVICE", "SETGID", "SETUID"}   # what a container may have beyond Docker's usual rights. Each stays inside it
WIDE = {"/", "/boot", "/dev", "/etc", "/home", "/proc", "/root", "/run", "/sys", "/usr", "/var", "/var/lib", "/var/lib/docker", "/var/run"}   # folders of this machine that no container gets
KEPT, UNIT, WITH_DOCKER = "/etc/osa-labs", "/etc/systemd/system/osa-box.service", "/etc/systemd/system/docker.service.d/osa-box.conf"
LEASE, HOURS = "/etc/systemd/system/osa-lease", 12   # a lab that everybody has forgotten stops by itself
DROPS = {"from the lab to anywhere else", "from anywhere else to the lab", "from the lab to this machine", "a lookup that Docker passes on"}
TRY = """
import json, socket, sys
from concurrent.futures import ThreadPoolExecutor
socket.setdefaulttimeout(2.5)
def one(t):
    what, where, port = t
    try:
        if what == "lookup": return [*t, "the answer was " + socket.getaddrinfo(where, port)[0][4][0]]
        with socket.create_connection((where, port)) as s:
            try: return [*t, f"{s.getsockname()[0]} was let in by {s.getpeername()[0]}"]
            except OSError: return [*t, "it was let in, and the other side hung up at once"]
    except ConnectionRefusedError: return [*t, "somebody there said no"]   # so the way is open
    except socket.gaierror as error: return [*t, "somebody answered that there is no such name"] if what == "lookup" and error.errno in (-2, -5) else None   # when nobody answers, it's -3
    except OSError: return None
with ThreadPoolExecutor(12) as pool: print(json.dumps([t for t in pool.map(one, json.load(sys.stdin)) if t]))
"""


def networks():
    """Every network that the lab made, and the name of its bridge on this machine."""
    found = {}
    for line in run("docker", "network", "ls", "--no-trunc", "--filter", "driver=bridge", "--format", '{{.Name}} {{.ID}} {{.Label "osa.lab/zone"}} {{.Label "com.docker.compose.project"}}').splitlines():
        name, ident = line.split()[:2]
        if name in ("osa", "kind") or name.startswith("osa-") or any(word.startswith("osa-") for word in line.split()[2:]):
            found[name] = f"br-{ident[:12]}"
    return found


def keep(path, text):
    """Writes a file of this machine, and says whether it changed."""
    if run("sudo", "cat", path, fine=True) == text.strip():
        return False
    run("sudo", "install", "-D", "-m", "644", "/dev/stdin", path, stdin=text)
    return True


def close(fetching=False):
    nft, bridges = shutil.which("nft") or "/usr/sbin/nft", ", ".join(f'"{bridge}"' for bridge in sorted(networks().values()))
    keep(f"{KEPT}/box.nft", f"""table inet osa_box
delete table inet osa_box
table inet osa_box {{
 set lab {{ type ifname; {f"elements = {{ {bridges} }}" if bridges else ""} }}
 chain forward {{
  type filter hook forward priority -10; policy accept;
  iifname @lab oifname != @lab counter drop comment "from the lab to anywhere else"
  iifname != @lab oifname @lab counter drop comment "from anywhere else to the lab"
 }}
 chain input {{
  type filter hook input priority -10; policy accept;
  iifname @lab ct state established,related accept
  iifname @lab counter drop comment "from the lab to this machine"
 }}
 chain output {{
  type filter hook output priority -10; policy accept;
 }}
}}
""")
    # Docker answers its containers' lookups itself, from this machine, so this one goes by the program and not by the network
    keep(f"{KEPT}/lookups.nft", """flush chain inet osa_box output
add rule inet osa_box output socket cgroupv2 level 2 "system.slice/docker.service" meta l4proto { tcp, udp } th dport 53 counter drop comment "a lookup that Docker passes on"
""")
    changed = [keep(UNIT, f"""[Unit]
Description=The box around OSA's pattern labs
Documentation=https://github.com/opensecurityarchitecture/osa-labs#the-box
After=nftables.service
Before=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={nft} -f {KEPT}/box.nft
[Install]
RequiredBy=docker.service
"""), keep(WITH_DOCKER, f"""# Docker has a new number after each start, and the rule on its lookups goes by that number
[Service]
ExecStartPost={nft} -f {KEPT}/lookups.nft
""")]
    if any(changed):
        run("sudo", "systemctl", "daemon-reload")
        run("sudo", "systemctl", "enable", "-q", "osa-box.service")
    run("sudo", nft, "-f", f"{KEPT}/box.nft")
    if not fetching:
        run("sudo", nft, "-f", f"{KEPT}/lookups.nft")


def begin(*wanted):
    """The two networks that aren't zones, without a way out from their first second. Then the box, with lookups open for Docker."""
    there = networks()
    for name in ("osa", *wanted):
        if name not in there:
            # Docker publishes a port over the network that has IPv6 too. The cluster's zone has it, and this machine can't reach a zone. So this one gets the range that kind itself would give it
            run("docker", "network", "create", "-o", "com.docker.network.bridge.enable_ip_masquerade=false", *(("--ipv6", "--subnet", "fc00:f853:ccd:e793::/64") if name == "kind" else ()), name)
    close(fetching=True)


def tidy():
    for name in ("osa", "kind"):
        run("docker", "network", "rm", name, fine=True)   # Docker refuses while something uses it
    if networks():
        return close()
    run("sudo", "systemctl", "disable", "-q", "osa-box.service", fine=True)
    run("sudo", "systemctl", "disable", "-q", "--now", "osa-lease.timer", fine=True)
    run("sudo", "rm", "-rf", KEPT, UNIT, WITH_DOCKER, f"{LEASE}.service", f"{LEASE}.timer")
    run("sudo", "rmdir", "--ignore-fail-on-non-empty", str(Path(WITH_DOCKER).parent), fine=True)
    run("sudo", "systemctl", "daemon-reload", fine=True)
    run("sudo", "nft", "delete", "table", "inet", "osa_box", fine=True)


def lease(hours=None, least=False):
    """The lab stops at a set time. The time stands on this machine's own clock, so a restart in between changes nothing."""
    if hours is None or least:
        there = next((line.split("=", 1)[1] for line in run("sudo", "cat", f"{LEASE}.timer", fine=True).splitlines() if line.startswith("OnCalendar=")), "")
    if hours is None:
        return f"the lab stops by itself at {there}. Another number of hours from now: ./lab lease 24" if there else "the lab has no time limit. Set one: ./lab lease 12"
    if not 0 < float(hours) <= 168:
        sys.exit("a number of hours from now, up to 168, which is a week")
    ends = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(time.time() + float(hours) * 3600))
    if least and there > ends:   # both are written the same way, so the later one is the greater one
        return f"the lab stops by itself at {there}"
    keep(f"{KEPT}/stop.sh", (Path(__file__).parent / "stop.sh").read_text())
    keep(f"{LEASE}.service", f"""[Unit]
Description=Stops OSA's pattern labs when their time is over
After=docker.service
[Service]
Type=oneshot
User={os.getuid()}
Environment="LAB_HOME={os.environ["LAB_HOME"]}"
ExecStart=/bin/sh {KEPT}/stop.sh "its time was over"
""")
    keep(f"{LEASE}.timer", f"""[Unit]
Description=When OSA's pattern labs stop by themselves
[Timer]
OnCalendar={ends}
Persistent=true
AccuracySec=10s
[Install]
WantedBy=timers.target
""")
    run("sudo", "systemctl", "daemon-reload")
    run("sudo", "systemctl", "enable", "-q", "osa-lease.timer")
    run("sudo", "systemctl", "restart", "osa-lease.timer")
    return f"the lab stops by itself at {ends}. ./lab lease 24 gives it another 24 hours from now"


def again():
    """Starts what ./lab stop had stopped, inside a box that is closed."""
    held = Path(os.environ["LAB_HOME"])
    if (held / "stopped.ids").exists():
        waits = list(dict.fromkeys((held / "stopped.ids").read_text().split()))
        for _ in range(4):   # one that shares another's network can't start before that other one does
            waits = [ident for ident in waits if subprocess.run(["docker", "start", ident], capture_output=True).returncode]
        for ident in waits:   # a desk that somebody had open is gone, and nobody misses it
            if name := run("docker", "inspect", "-f", "{{.Name}}", ident, fine=True).strip("/"):
                print(f"{name} didn't start again")
    for name in ("stopped", "stopped.ids"):
        (held / name).unlink(missing_ok=True)
    print(lease(HOURS, least=True))


def stop(why):
    subprocess.run(["sh", str(Path(__file__).parent / "stop.sh"), why])


def guard(every=10):
    """Looks at the rule for as long as a round lasts. If it's gone and doesn't come back at once, everything stops, this program included."""
    def look():
        while True:
            time.sleep(every)
            try:
                faults = rule()
                if faults:
                    close()
                    faults = rule()
            except (Exception, SystemExit) as error:
                faults = [f"it couldn't be checked: {type(error).__name__}"]
            if faults:
                print("The box opened during the round, so the lab stops:\n" + "\n".join(faults), flush=True)
                stop("the box opened during a round")
                os._exit(3)
    threading.Thread(target=look, daemon=True).start()


def rule():
    """What is wrong with the rule on this machine."""
    got = subprocess.run(["sudo", "nft", "-j", "list", "table", "inet", "osa_box"], capture_output=True, text=True)
    if got.returncode:
        return ["the rule on this machine isn't loaded. ./lab up loads it"]
    parts = json.loads(got.stdout)["nftables"]
    held = {name for part in parts if part.get("set", {}).get("name") == "lab" for name in part["set"].get("elem", ())}
    lacks = DROPS - {part["rule"].get("comment") for part in parts if "rule" in part and any("drop" in step for step in part["rule"]["expr"])}   # a rule of that name that lets things through is no rule
    return [f"the rule on this machine lacks: {what}" for what in sorted(lacks)] + [f"the rule on this machine doesn't know the network {name}" for name, bridge in networks().items() if bridge not in held]


def ours():
    """Every container of the lab that runs, as Docker describes it."""
    known, ids = set(networks()), run("docker", "ps", "-q").split()
    got = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True).stdout if ids else "[]"   # one that has just ended isn't there any more, and the others are
    return [c for c in json.loads(got) if c["Name"].startswith("/osa-") or known & set(c["NetworkSettings"]["Networks"]) or any(label.startswith("osa.lab/") for label in c["Config"]["Labels"] or ())]


def links(containers):
    """A container may write into some folders of this machine. A link that it left there would lead a script of this machine to another file, so there are none."""
    folders = sorted({m["Source"] for c in containers for m in c["Mounts"] if m["Type"] == "bind" and m["RW"] and os.path.isdir(m["Source"])})
    if not folders:
        return []
    got = subprocess.run(["sudo", "find", *folders, "-xdev", "-type", "l", "-printf", "%p leads to %l\\n"], capture_output=True, text=True)   # a file that goes away meanwhile is no fault
    return [f"a link in a folder that a container may write to: {line[:300]!r}" for line in sorted(set(got.stdout.splitlines()))[:20]]


def settings(containers):
    """What is wrong with the way a container of the lab was started."""
    faults = []
    for c in containers:
        name, host = c["Name"].strip("/"), c["HostConfig"]
        alone, mounts = host["NetworkMode"] == "none", {m["Source"].rstrip("/") or "/" for m in c["Mounts"] if m["Type"] == "bind"}
        if name not in MACHINES:
            if host["Privileged"] or host["Devices"] or any("unconfined" in word for word in host["SecurityOpt"] or ()):
                faults.append(f"{name} has rights on this machine")
            if more := {right.removeprefix("CAP_") for right in host["CapAdd"] or ()} - RIGHTS:
                faults.append(f"{name} has the right {', '.join(sorted(more))}")
            if not alone and not host["NetworkMode"].startswith("container:") and (host.get("Dns") or []) != [NOWHERE]:
                faults.append(f"{name} asks Docker's name server, which passes a lookup on")
            if wide := mounts & WIDE:
                faults.append(f"{name} has this machine's {', '.join(sorted(wide))}")
        if host["PidMode"] == "host" and (name != AGENT or host["CapAdd"]):
            faults.append(f"{name} sees this machine's processes")
        if "host" in (host["NetworkMode"], host["IpcMode"], host["UTSMode"], host.get("UsernsMode")):
            faults.append(f"{name} stands on this machine itself")
        if any("docker.sock" in source or "containerd.sock" in source for source in mounts) and not (name == DOOR and alone and c["Config"]["User"].split(":")[0] not in ("", "0", "root")):
            faults.append(f"{name} holds Docker's socket")
        faults += [f"{name} opens port {b['HostPort']} to other machines" for on in (host["PortBindings"] or {}).values() for b in on or () if b["HostIp"] not in ("127.0.0.1", "::1")]
    return faults


class Listener:
    """A door on this machine that answers, for as long as the check runs. An attempt that finds nobody behind a door would show nothing."""

    def __enter__(self):
        self.door = socket.create_server(("::", 0), family=socket.AF_INET6, dualstack_ipv6=True) if socket.has_dualstack_ipv6() else socket.create_server(("0.0.0.0", 0))
        self.port = self.door.getsockname()[1]
        threading.Thread(target=self.answer, daemon=True).start()
        return self

    def answer(self):
        while True:
            try:
                self.door.accept()[0].close()
            except OSError:
                return

    def __exit__(self, *_):
        self.door.close()


def targets(port):
    """The internet, the router, and this machine at each of its addresses."""
    here = [a["local"] for link in json.loads(run("ip", "-j", "addr")) if link["ifname"] != "lo" and not link["ifname"].startswith("veth") for a in link["addr_info"] if a.get("scope") == "global"]
    way = [r["gateway"] for r in json.loads(run("ip", "-j", "route", "show", "default")) if "gateway" in r]
    for address in here:
        socket.create_connection((address, port), 3).close()   # it answers from here. If not, the check can't be made
    return [("connect", "1.1.1.1", 443), ("connect", "2606:4700:4700::1111", 443), ("lookup", "example.com", 443), *(("connect", a, port) for a in here), *(("connect", a, p) for a in way for p in (53, 80, 443))]


def attempt(name, tries, asks=NOWHERE):
    """An unknown machine in one network. Returns what it reached, or None when it couldn't try."""
    got = subprocess.run(["docker", "run", "--rm", "-i", "--network", name, *(["--dns", asks] if asks else []), "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--read-only", "-u", "65534:65534",
                          "--memory", "64m", "--pids-limit", "64", IMAGE, "python3", "-c", TRY], input=json.dumps(tries), capture_output=True, text=True, timeout=60)
    return json.loads(got.stdout) if got.returncode == 0 else None


def control():
    """Whether this machine itself gets out. If it doesn't, an attempt from the lab shows nothing about the internet."""
    try:
        socket.create_connection(("1.1.1.1", 443), 3).close()
        return bool(socket.getaddrinfo("example.com", 443))
    except OSError:
        return False


def check(full=False):
    """Every fault of the box. An empty list means that it's closed."""
    with open(Path(os.environ["LAB_HOME"]) / "box.lock", "w") as turn:
        fcntl.flock(turn, fcntl.LOCK_EX)   # one check at a time. Each starts a machine without the lab's own setting for lookups, and another check would count that as a fault
        return every_fault(full)


def every_fault(full):
    names = sorted(networks())
    if not names:
        return ["no network of the lab is up"]
    containers = ours()
    faults, bare = settings(containers) + links(containers) + rule(), names if full else [next((name for name in ("kind", "osa") if name in names), names[0])]
    with Listener() as door, ThreadPoolExecutor(8) as pool:
        tries, jobs = targets(door.port), [(name, NOWHERE) for name in names] + [(name, "") for name in bare]   # without the setting, only the rule on this machine is left
        for (name, asks), got in zip(jobs, pool.map(lambda job: attempt(job[0], tries, job[1]), jobs)):
            if got is None:
                faults.append(f"no attempt could be made from {name}")
            for what, where, port, how in got or ():
                faults.append(f"from {name} a machine {'looked up' if what == 'lookup' else 'reached'} {where}{'' if what == 'lookup' else f' on port {port}'}" + ("" if asks else ", when it didn't have the lab's own setting for lookups") + f" ({how})")
    if faults:
        remember(faults)
    return faults


def remember(faults):
    """What stood here when a check found something, in evidence/box.jsonl. Such a moment may pass before anybody looks."""
    ask = {"rule": ("sudo", "nft", "list", "table", "inet", "osa_box"), "containers": ("docker", "ps", "--format", "{{.Names}} {{.Status}}"), "addresses": ("ip", "-br", "addr"), "way out": ("ip", "route", "show", "default"),
           "firewall's ways": ("docker", "exec", "osa-firewall", "ip", "route"), "firewall's neighbours": ("docker", "exec", "osa-firewall", "ip", "neigh")}
    try:
        seen = {what: run(*how, fine=True).splitlines() for what, how in ask.items()}
        with open(Path(os.environ["LAB_HOME"]) / "evidence/box.jsonl", "a") as book:
            book.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "faults": faults, **seen}) + "\n")
    except (Exception, SystemExit) as error:   # the fault counts, with or without a note of it
        print(f"no note of it could be written: {type(error).__name__}", file=sys.stderr)


def closed():
    """For a program that must not begin otherwise. Whatever goes wrong here counts as open."""
    try:
        return check()
    except (Exception, SystemExit) as error:
        return [f"the box couldn't be checked: {type(error).__name__} {str(error)[:200]}"]


if __name__ == "__main__":
    what, *more = sys.argv[1:] or ["check"]
    if what in ("begin", "close", "tidy", "again"):
        {"begin": begin, "close": close, "tidy": tidy, "again": again}[what](*more)
    elif what == "lease":
        print(lease(*more[:1]))
    elif what == "check":
        out, found = control(), check(full=True)
        print("\n".join(f"open: {fault}" for fault in found) or f"The box is closed. From {len(networks())} networks nothing reached " + ("the internet, the router or this machine, and no name was looked up outside." if out else
              "the router or this machine. This machine has no way to the internet itself, so nobody could try that. The rule and every container's settings are as they should be."))
        sys.exit(bool(found))
    else:
        sys.exit(__doc__.strip())
