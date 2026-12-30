#!/usr/bin/env python3
"""The command at the desks of the DMZ's lab. What works depends on who you are.

  dmz ask "a question" [--file PATH | --virus]     Lea: sends a question to the company, from outside
  dmz mail ana@osa.test "a text" [--virus]         Lea: writes to somebody in the company
  dmz open https://supplier.test/                  Ana: opens a site through the web proxy, with the device's certificate
  dmz open URL --direct                            Ana: the same without the proxy
  dmz published                                    Noor, Nils: every service that the outside can reach, with its owner and its end date
  dmz alerts                                       Omar: what a person should look at
  dmz alerts --wait "WORDS" [SECONDS] [SINCE]      Omar: waits for a new alert with those words, and fails without one
  dmz alerts --since 2026-12-30T09:00:00Z          Omar: the alerts from that time on
  dmz find TEXT                                    Omar: a search in the records of the DMZ's servers
  dmz isolate SERVER why | release SERVER          Omar: cuts a server off on both firewalls, open sessions included
"""

import json
import re
import smtplib
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from common import No, program_call

ME, WALLS = ("/me.pem", "/me-key.pem"), ("https://zone-firewall.osa.test:8445", "https://outer-firewall.osa.test:8445")
VIRUS = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"   # the harmless text that every scanner knows


def flag(name, value=False):
    if name not in sys.argv:
        return None
    at = sys.argv.index(name)
    got = sys.argv[at + 1] if value else True
    del sys.argv[at:at + 2 if value else at + 1]
    return got


def ask(question, *_):
    path, virus = FLAGS["--file"], FLAGS["--virus"]
    data = VIRUS.encode() if virus else Path(path).read_bytes() if path else b""
    line, parts = uuid.uuid4().hex, [("question", "", question.encode())] + ([("file", '; filename="note.txt"', data)] if data else [])
    body = b"".join(f'--{line}\r\nContent-Disposition: form-data; name="{n}"{more}\r\n\r\n'.encode() + text + b"\r\n" for n, more, text in parts) + f"--{line}--\r\n".encode()
    request = urllib.request.Request("https://front.osa.test:8443/enquiries", body, {"Content-Type": f"multipart/form-data; boundary={line}", "User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(request, context=ssl.create_default_context(cafile="/lab/ca.pem"), timeout=20) as got:
            return {"answer": got.status, "page": got.read().decode()[-160:]}
    except urllib.error.HTTPError as error:
        return {"answer": error.code}


def mail(to, text, *_):
    with smtplib.SMTP("mail-in.osa.test", 25, "mail.supplier.test", timeout=20) as relay:
        relay.starttls(context=ssl.create_default_context(cafile="/lab/ca.pem"))
        try:
            relay.sendmail("lea@supplier.test", [to], f"From: lea@supplier.test\r\nTo: {to}\r\nSubject: {text[:60]}\r\n\r\n{VIRUS if FLAGS['--virus'] else text}\r\n")
            return {"taken": True, "to": to}
        except (smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError, smtplib.SMTPSenderRefused) as error:
            return {"taken": False, "why": str(error)[:200]}


def open_(url, *_):
    way = [] if FLAGS["--direct"] else ["--proxy", "https://web-proxy.osa.test:3129", "--proxy-cacert", "/lab/ca.pem", "--proxy-cert", ME[0], "--proxy-key", ME[1]]
    got = subprocess.run(["curl", "-sSv", "-m", "10", *way, "--cacert", "/lab/internet-ca.pem", url], capture_output=True, text=True)
    if got.returncode == 0:
        return {"page": got.stdout[:200]}
    why = re.findall(r"TLS alert, ([a-z ]*certificate[a-z ]*)|curl: \(\d+\) (.*)", got.stderr)   # curl's last line leaves out what was wrong with a certificate
    return {"no page": next((a.strip() for a, _ in why if a), ". ".join(b for _, b in why))[:240]}


def published(*_):
    return [r for r in program_call("https://policy.osa.test:8443/rules", pair=ME) if r["from"] == "outside"]


def lines(file, words="", last=30):
    file = Path(file)
    return [json.loads(line) for line in (file.read_text().splitlines() if file.exists() else []) if words in line][-last:]


def alerts(*words):
    file = "/evidence/alerts/alerts.jsonl"
    if words[:1] == ("--since",) and len(words) > 1:
        return [a for a in lines(file, last=500) if a["time"] >= words[1]]
    if words[:1] != ("--wait",) or len(words) < 2:
        return lines(file)
    seconds, since = words[2] if len(words) > 2 else "60", words[3] if len(words) > 3 else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    until = time.time() + int(seconds)
    while time.time() < until:
        for found in lines(file, last=500):
            if found["time"] >= since and words[1].lower() in json.dumps(found).lower():
                return found
        time.sleep(1)
    sys.exit(f"no alert with those words in {seconds} seconds")


def cut(what, server, *why):
    begun = time.time()
    said = {wall[8:].split(".")[0]: program_call(f"{wall}/{what}", "POST", {"zone": server, "why": " ".join(why)}, pair=ME)["cut off"] for wall in WALLS}
    return {**said, "seconds": round(time.time() - begun, 2)}


FLAGS = {"--virus": flag("--virus"), "--direct": flag("--direct"), "--file": flag("--file", True)}
COMMANDS = {"ask": ask, "mail": mail, "open": open_, "published": published, "alerts": alerts, "find": lambda *w: lines("/evidence/records/records.jsonl", " ".join(w)),
            "isolate": lambda *w: cut("isolate", *w), "release": lambda *w: cut("release", *w)}
try:
    print(json.dumps(COMMANDS[sys.argv[1]](*sys.argv[2:]), indent=1))
except (KeyError, IndexError, TypeError):
    sys.exit(__doc__)
except No as no:
    sys.exit(f"refused ({no.code}): {no.why[:300]}")
except OSError as error:
    sys.exit(f"no answer: {getattr(error, 'reason', error)}")
