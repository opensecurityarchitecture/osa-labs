"""The rules as text: what makes one fit to load, and what the firewall makes of the approved ones."""

import datetime

ZONES = ("outside", "dmz", "apps", "data", "shared", "admin", "security", "users", "cards", "recovery", "build", "old")
ADMINISTRATION = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM"}
LONGEST, LONGEST_LOG = 183, 60   # days: a rule ends at the next review, and log-only mode stops nothing, so it ends too


def when(text):
    return datetime.datetime.fromisoformat(text).astimezone(datetime.timezone.utc)




def date(text, now=None):
    """"+90 days" or "+85 seconds" from now, or the date as it stands."""
    if not text.startswith("+"):
        return text
    number, unit = text[1:].split()
    return ((now or datetime.datetime.now(datetime.timezone.utc)) + datetime.timedelta(**{unit: float(number)})).isoformat(timespec="seconds")


def wrong(plan, zones, now=None):
    """Everything that keeps these files from going live, in words for the author."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    out, seen, machines = [], set(), plan["machines"]
    for name, m in machines.items():
        out += [f"{name} has no {field} in the plan" for field in ("zone", "owner", "does", "harm") if not m.get(field)]
        if m.get("zone") not in ZONES:
            out.append(f"{name} is in {m.get('zone')}, which isn't a zone")
    for zone, file in zones.items():
        if file.get("mode") not in ("log", "block"):
            out.append(f"{zone} has no mode: log or block")
        if file.get("mode") == "log":
            until = file.get("log until")
            if not until or not now < when(until) <= now + datetime.timedelta(days=LONGEST_LOG):
                out.append(f"{zone} only logs, and has no end date within {LONGEST_LOG} days")
        for rule in file.get("rules", []):
            ident = rule.get("id") or "a rule without an id"
            out += [f"{ident} has no {'end date' if field == 'ends' else field}" for field in ("owner", "reason", "from", "to", "port", "ends") if not rule.get(field)]
            if ident in seen:
                out.append(f"{ident} is there twice")
            seen.add(ident)
            source, target, port = rule.get("from"), rule.get("to"), rule.get("port")
            if source and source not in ZONES and source not in machines:
                out.append(f"{ident} is open to {source}. Name one zone or one machine of the plan")
            if target == "outside":
                if source not in plan.get("may call out", []):
                    out.append(f"{ident} lets {source} call the internet. The plan names the servers that may: {', '.join(plan.get('may call out', [])) or 'none'}")
                if zone != "outside":
                    out.append(f"{ident} leads outside. Put it in that zone's file")
            elif target and target not in machines:
                out.append(f"{ident} leads to {target}. Name one machine of the plan")
            elif target and machines[target].get("zone") != zone:
                out.append(f"{ident} opens {target}, which is in {machines[target].get('zone')}. Put it in that zone's file")
            if port and (not isinstance(port, int) or not 0 < port < 65536):
                out.append(f"{ident} opens port {port}. Name one port")
            if rule.get("over", "tcp") not in ("tcp", "udp"):
                out.append(f"{ident} goes over {rule['over']}. Name tcp or udp")
            if rule.get("ends"):
                try:
                    if when(rule["ends"]) > now + datetime.timedelta(days=LONGEST):
                        out.append(f"{ident} ends in more than {LONGEST} days")
                except ValueError:
                    out.append(f"{ident} has an end date that can't be read: {rule['ends']}")
            zone_of = machines.get(source, {}).get("zone", source)
            for pair in plan["never"]:
                if (zone_of, zone) == (pair["from"], pair["to"]):
                    out.append(f"{ident} leads from {pair['from']} to {pair['to']}: {pair['why']}")
            if port in ADMINISTRATION and source != plan["gateway"]:
                out.append(f"{ident} opens {ADMINISTRATION[port]} to {source}. Administration comes through {plan['gateway']} alone")
    return out


def still_on(approved, now=None):
    """The rules whose end date hasn't come."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return [r for z in approved["zones"].values() for r in z.get("rules", []) if when(r["ends"]) > now]


def ends(rule, machines):
    """Each end of a rule, by its name and by its zone."""
    return {name for end in (rule["from"], rule["to"]) for name in (end, machines.get(end, {}).get("zone", end))}


def crosses(rule, machines):
    """Whether a rule's connection passes the outer firewall: one of its ends is outside."""
    return "outside" in ends(rule, machines)


def nft(approved, where, cut_off=(), now=None, outer=False):
    """The firewall's own words for the approved rules. `where` gives each name its addresses, and each zone its two networks.

    A packet from the side that opened the connection has to match a rule every time, and not only the first. So a rule that ends, or a zone that is cut
    off, ends the open sessions too. `cut_off` names zones, or single machines.
    """
    keys = {"ip": "ip saddr . ip daddr . meta l4proto . th dport", "ip6": "ip6 saddr . ip6 daddr . meta l4proto . th dport"}
    sets = [f" set {name}{end} {{ type {kind} . {kind} . inet_proto . inet_service; flags dynamic,timeout; timeout 2m; }}"
            for name in ("allowed", "refused", "noticed") for end, kind in (("", "ipv4_addr"), ("6", "ipv6_addr"))]
    machines = approved["plan"]["machines"]
    lines = []
    for zone in sorted(cut_off):
        for n, family in enumerate(("ip", "ip6")):
            there = ", ".join(where[m][n] for m, about in machines.items() if zone in (m, about["zone"]) and about.get("managed", True))
            if there:
                lines += [f'{family} {side} {{ {there} }} counter drop comment "{zone} is cut off"' for side in ("saddr", "daddr")]
    lines += ["ct state established,related ct direction reply accept", "ct state related meta l4proto { icmp, ipv6-icmp } accept"]
    for rule in [r for r in still_on(approved, now) if not outer or crosses(r, machines)]:
        for n, family in enumerate(("ip", "ip6")):
            note = f"update @allowed{'6' if n else ''} {{ {keys[family]} counter }}"
            lines.append(f"{family} saddr {where[rule['from']][n]} {family} daddr {where[rule['to']][n]} {rule.get('over', 'tcp')} dport {rule['port']} {note} counter accept comment \"{rule['id']}\"")
    for zone, file in approved["zones"].items():
        if file["mode"] == "log":
            for n, family in enumerate(("ip", "ip6")):
                there = ", ".join(where[m][n] for m, about in machines.items() if about["zone"] == zone and about.get("managed", True))
                if there:
                    lines += [f"{family} daddr {{ {there} }} update @noticed{'6' if n else ''} {{ {keys[family]} counter }}", f'{family} daddr {{ {there} }} counter accept comment "{zone} only logs"']
    lines += [f"{family} saddr != {'0.0.0.0' if family == 'ip' else '::'} update @refused{'6' if n else ''} {{ {keys[family]} counter }}" for n, family in enumerate(("ip", "ip6"))]
    lines += ['counter drop comment "no rule"']
    return "table inet lab {\n" + "\n".join(sets) + "\n chain managed { }\n}\nflush chain inet lab managed\ntable inet lab {\n chain managed {\n  " + "\n  ".join(lines) + "\n }\n}\n"
