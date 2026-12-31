#!/usr/bin/env python3
"""The command for the AI in security operations. It signs in with your certificate from the monitoring platform.

  ai queue                         the alerts, the most likely attacks first, and those that the AI closed
  ai watch                         follow the model at work: what it gets, its words as they come, and what the checks did. Ctrl+C ends it
  ai alert A12                     the original record beside the AI's answer
  ai assess A12 [--rented]         ask the model again. --rented asks the vendor's model, which gets masked text only
  ai ask A12 [--rented] "..."      a question about one alert. A CVE number or a record that isn't there gives "not found"
  ai decide A12 accept|change|reject your reason
  ai sample                        the samples so far, and the errors by kind
  ai sample pick 5 | show W7 | judge W7 attack|harmless      a random pick from what the AI closed. Its answer comes after yours
  ai limits                        the signed table: what the AI may do alone, and who decides on the rest
  ai proposals | approve P1 | refuse P1
  ai state | stop | start          the switch belongs to the duty lead and the security manager
  ai versions | back               the approved versions, and the way back to the last good one
  ai propose NAME                  puts a change from /changes in the register, which tries it on recorded attacks
  ai change C1 | approve C1        read a change and its replay, and sign it as the second person
  ai edit NAME                     tries to write past the register, which refuses it
  ai vendor                        what the model's vendor changed, and when it told us
"""

import json
import re
import subprocess
import sys
import textwrap
import time
from base64 import b64encode
from pathlib import Path

from common import No, program_call
from shared import canonical

ME = ("/me.pem", "/me-key.pem")
GATE, SERVICE, REGISTER, ISOLATION = (f"https://{name}.osa.test:8443" for name in ("ai-gate", "ai-service", "ai-register", "isolation"))


def ask(url, method="GET", body=None):
    return program_call(url, method, body, pair=ME, wait=900)


def queue():
    got = ask(f"{GATE}/queue")
    print(f"The order: {got['order']}")
    for a in got["alerts"]:
        said = (a["decision"] or {}).get("text") if isinstance(a["decision"], dict) else None
        print(f"{a['alert']:>5}  {'-' if a['score'] is None else a['score']:>3}  {a['level']:<9} {a['machine'] or '':<10} {a['title'][:46]:<46} {'closed by the AI' if a['closed'] else a['verdict'] or ('not read by the AI' if a['score'] is None else '')} {said or ''}")


def watch(seconds=None):
    """Follows the AI service's own record. The last piece of work comes first, so that there is something to see."""
    path, until = Path("/ai-evidence/service/live.jsonl"), time.time() + float(seconds) if seconds else None
    while not path.exists():
        time.sleep(1)
    with open(path) as file:
        lines = file.readlines()
        start = max((i for i, line in enumerate(lines) if '"kind": "asked"' in line), default=len(lines))
        for line in lines[start:]:
            show(json.loads(line))
        half = ""
        while not until or time.time() < until:
            half += (new := file.readline())
            if half.endswith("\n"):   # a line may arrive in two pieces
                show(json.loads(half))
                half = ""
            elif not new:
                time.sleep(0.1)


def readable(line):
    """One record as the model gets it, set out for a person."""
    found = re.match(r'<data-\w+ record="([^"]*)">(.*)</data-\w+>$', line)
    if not found:
        return line
    try:
        r = json.loads(found[2])
    except ValueError:
        return line
    what = " | ".join(str(r[k]) for k in ("host", "machine", "program", "title", "message") if r.get(k))
    return f"  {found[1][:12]:12}  {r.get('time', '')[11:19]:8}  {what}"


def show(x):
    # Attackers write part of this text, so nothing in it may steer the terminal
    say = lambda text="", end="\n": print("".join(c for c in text if c.isprintable() or c == "\n"), end=end, flush=True)
    if x["kind"] == "asked":
        say(f"\n{'=' * 78}\n{x['time'][11:19]}  {x['alert']} goes to the {x['engine']} model, with {x['records']} record{'' if x['records'] == 1 else 's'}. Names and secrets are masked.\n")
        for line in x["text"].splitlines()[:6]:
            say(textwrap.shorten(readable(line), 260, placeholder=" ...") if not line.startswith("<data-") else readable(line)[:260])
        say("\nThe model says:")
    elif x["kind"] == "word":
        say(x["text"], end="")
    elif x["kind"] == "answered":
        say(f"{x['text']}\n({x['seconds']} s)")
    elif x["kind"] == "searched":
        say(f"\nIt asked for a search: \"{x['text']}\". {x['records']} record{' came' if x['records'] == 1 else 's came'} back.")
    elif x["kind"] == "checked":
        say(f"\nThe checks: {x['alert']} has a score of {x['score']}, and is {'closed' if x['closed'] else 'open'}. The model's verdict: {x['verdict'] or 'none'}.")
        for r in x["removed"]:
            say(f"  {r}" if r.startswith("the ") else f"  taken out: {r}")
        p = x["proposal"]
        say("  no proposal" if not p else f"  proposal to {p['action']} {p['machine']}: " + ("done" if p.get("done") else p.get("refused") or f"waits for {p.get('waits for')}"))


def sample(words):
    if not words:
        return ask(f"{GATE}/samples")
    if words[0] == "pick":
        return ask(f"{GATE}/samples", "POST", {"number": int((words[1:] or [5])[0])})
    return ask(f"{GATE}/samples/{words[1]}", *(("POST", {"verdict": words[2]}) if words[0] == "judge" else ()))


def main(what="", *words):
    words, engine = [w for w in words if w != "--rented"], "rented" if "--rented" in words else "local"
    first = (words or [""])[0]
    if what == "queue":
        return queue()
    if what == "watch":
        return watch(*words[:1])
    if what in ("state", "proposals"):
        return ask(f"{GATE}/{what}") | ({"version": ask(f"{SERVICE}/state")} if what == "state" else {}) if what == "state" else ask(f"{GATE}/{what}")
    if what == "alert":
        return ask(f"{GATE}/alerts/{first}")
    if what == "assess":
        return ask(f"{SERVICE}/assess", "POST", {"alert": first, "engine": engine})
    if what == "ask":
        return ask(f"{SERVICE}/ask", "POST", {"alert": first, "engine": engine, "question": " ".join(words[1:])})
    if what == "decide" and len(words) > 2:
        return ask(f"{GATE}/alerts/{first}/decision", "POST", {"choice": words[1], "reason": " ".join(words[2:])})
    if what == "sample":
        return sample(words)
    if what == "limits":
        return ask(f"{ISOLATION}/allowed")
    if what in ("approve", "refuse") and first.startswith("P"):
        return ask(f"{GATE}/proposals/{first}/{what}", "POST", {})
    if what in ("stop", "start"):
        return ask(f"{GATE}/switch", "POST", {"on": what == "start"})
    if what == "versions":
        return ask(f"{REGISTER}/versions")
    if what == "back":
        return ask(f"{REGISTER}/back", "POST", {})
    if what in ("propose", "edit"):
        change = json.loads(Path(f"/changes/{first}.json").read_text())
        return ask(f"{REGISTER}/changes", "POST", change) if what == "propose" else ask(f"{REGISTER}/{next(iter(change['change'])).replace(' ', '-')}", "PUT", change)
    if what == "change":
        return ask(f"{REGISTER}/changes/{first}")
    if what == "approve" and first.startswith("C"):
        text = canonical(ask(f"{REGISTER}/changes/{first}")["signed"])   # what you read is what you sign
        made = subprocess.run(["openssl", "dgst", "-sha384", "-sign", "/me-key.pem"], input=text, capture_output=True, check=True).stdout
        return ask(f"{REGISTER}/changes/{first}/approve", "POST", {"signature": b64encode(made).decode()})
    if what == "vendor":
        return ask(f"{SERVICE}/vendor")
    sys.exit(__doc__)


if __name__ == "__main__":
    try:
        said = main(*sys.argv[1:])
        if said is not None:
            print(json.dumps(said, indent=1))
    except No as no:
        sys.exit(f"refused ({no.code}): {no.why}")
    except OSError as error:
        sys.exit(f"no answer: {getattr(error, 'reason', error)}")
    except IndexError:
        sys.exit(__doc__)
    except KeyboardInterrupt:
        print()
