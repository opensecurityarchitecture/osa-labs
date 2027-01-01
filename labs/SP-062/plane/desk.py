#!/usr/bin/env python3
"""
The command `data`: work with important data, let it out by an approved way, and look into it with care when something is odd.

  Everybody on the staff
  data sets                             the sets, with their class and their owner
  data notice [sign]                    what is recorded about your work, and why. `sign` says that you have read it
  data mine                             the last records about you
  data open SET FROM-TO                 open records, such as `data open designs 1-3`
  data export SET FROM-TO ["WHY"]       take records out into a file. More than twenty in a day need a reason and a manager
  data files                            your files
  data send FILE ADDRESS ["WHY"]        by mail
  data paste ADDRESS "TEXT"             a text of your own, by mail or into a tool
  data share FILE PERSON DAYS "WHY" [copy]    a link for one person at a partner. It is for reading, unless you add `copy`
  data links | end LINK                 your links | end one now
  data folder NAME "TEXT"               put a text into the team's folder
  data questions | answer ["TEXT"]      what the case team asks you | your answer

  Vera, at a partner
  data get LINK [keep]                  read what somebody shared with you | keep a copy

  Paul and Ines, who are managers
  data waiting | yes N "WHY" | no N "WHY"     exports that wait
  data allow WHO                        somebody new in a role may use the sets that you own
  data scan                             Ines: copies in the team's folder that nobody has listed

  Hana, in HR
  data join WHO ROLE DATE               somebody starts, and the checks were done on that date
  data leaves WHO DATE                  somebody's last day

  Mei, the administrator
  data staff                            the staff list. Hana and the case team see it too
  data shut WHO                         the last day: close the account, and change the secrets that this person knew

  Sam, who looks after the store of the records
  data store list WHO                   the names of the records about one person
  data store delete WHO                 try to delete the newest of them

  Omar, in security operations
  data alerts [--wait WORDS SECONDS [SINCE]]
  data records [SET]                    the use of a set, with a sign in place of each name. A search for one person needs a case

  Grace, Hana and June, the case team
  data case                             the cases
  data case N                           one case, with its file and its decisions
  data case new WHO "WHY" [WHEN]        open one. Omar may do this too. WHEN is the time of the discovery, if it was earlier
  data case N note "TEXT" | ask WHO "TEXT"
  data case N propose ACTION "WHY" "WHY NOTHING MILDER" [ADDRESS]    look-back, suspend, restore, recall or close
  data case N agree [M]                 the second person. M is the number of the proposal, when several wait
  data case N refuse [M] "WHY"          no to a proposal, or take your own back
"""

import json
import sys
import time
from pathlib import Path

from common import No, program_call, stamp

PAIR = ("/me.pem", "/me-key.pem") if Path("/me.pem").exists() else None
DATA, ROUTES, WATCH, CASES = (f"https://{h}.osa.test:8443/" for h in ("critical-data", "routes", "data-watch", "data-cases"))


def ask(url, method="GET", body=None):
    return program_call(url, method, body, pair=PAIR, wait=40)


def clean(text):
    """Others write some of this text. Signs that move the cursor are shown as numbers."""
    return "".join(c if c.isprintable() or c == "\n" else f"\\u{ord(c):04x}" for c in text)


def say(what):
    print(clean(what if isinstance(what, str) else json.dumps(what, indent=1, ensure_ascii=False)))


def rows(all_):
    say("\n".join("  ".join(f"{k} {v if isinstance(v, str) and '  ' not in v and v.isprintable() else json.dumps(v, ensure_ascii=False)}" for k, v in r.items() if v not in (None, "", [], {})) for r in all_) or "nothing")


def alerts(*words):
    if words[:1] != ("--wait",):
        return rows(ask(WATCH + "alerts")[-15:])
    until, since = time.time() + int(words[2]), words[3] if len(words) > 3 else stamp()
    while time.time() < until:
        for r in ask(WATCH + "alerts"):
            if r["time"] >= since and words[1].lower() in json.dumps(r).lower():
                return say(json.dumps(r))
        time.sleep(1)
    sys.exit(f"no alert with those words in {words[2]} seconds")


def newest(found):
    return found[-1]["n"] if found else sys.exit("there is none yet")


def case(*words):
    if not words:
        return rows(ask(CASES + "cases"))
    if words[0] == "new":
        return say(ask(CASES + "cases", "POST", {"who": words[1], "why": words[2], "discovered": words[3] if len(words) > 3 else ""}))
    n = newest(ask(CASES + "cases")) if words[0] == "last" else int(words[0])
    if len(words) == 1:
        return say(ask(f"{CASES}cases/{n}"))
    body = {"note": lambda text: {"text": text}, "ask": lambda who, text: {"who": who, "text": text}, "agree": lambda m=0: {"n": int(m)}, "refuse": lambda *m: {"n": int(m[0]) if len(m) > 1 else 0, "why": m[-1]}, "propose": lambda act, why, milder, about="": {"action": act, "why": why, "milder": milder, "about": about}}[words[1]](*words[2:])
    say(ask(f"{CASES}cases/{n}/{words[1]}", "POST", body))


def last(kind):
    """`last` stands for the number of your newest file, link or request."""
    return newest(ask({"file": DATA + "files", "link": ROUTES + "links", "wait": DATA + "waiting"}[kind]))


def number(word, kind):
    return last(kind) if word == "last" else int(word)


def store(what, who):
    """The store with an administrator's account. It names the records, and what they say stays shut."""
    from bucket import Archive
    key = Path("/store.key")
    keeper = Archive("sam", key.read_text().strip()) if key.exists() else sys.exit("the account for the store is with Sam, on the computer for that work")
    code, _, _ = keeper.call("GET", "/activity", {"versions": "", "prefix": f"{who}/"})
    if code != 200:
        sys.exit(f"{code} the store doesn't let this account in")
    found = list(keeper.first(prefix=f"{who}/").items())
    if what == "list" or not found:
        return say("\n".join(name for name, _ in found[-20:]) or "nothing")
    name, version = found[-1]
    code, _, _ = keeper.call("DELETE", f"/activity/{name}", {"versionId": version})
    if code >= 400:
        sys.exit(f"{code} the store keeps {name}. Nobody can delete a record before its time, an administrator included")
    say(f"deleted {name}")


def answer(text=None):
    say(ask(CASES + "answer", "POST", {"text": text or Path("/says.txt").read_text().strip()}))


def main(word="", *rest):
    decide = lambda yes, n, why: say(ask(DATA + "decide", "POST", {"n": number(n, "wait"), "yes": yes, "why": why}))
    act = {
        "sets": lambda: rows({"set": k, **v} for k, v in ask(DATA + "sets").items()), "mine": lambda: rows(ask(WATCH + "mine")), "files": lambda: rows(ask(DATA + "files")),
        "notice": lambda sign="": say(ask(DATA + "sign", "POST", {}) if sign == "sign" else ask(DATA + "notice")),
        "open": lambda name, records: say(ask(DATA + "open", "POST", {"set": name, "records": records})["text"]), "export": lambda name, records, why="": say(ask(DATA + "export", "POST", {"set": name, "records": records, "why": why})),
        "send": lambda file, to, why="": say(ask(ROUTES + "send", "POST", {"file": number(file, "file"), "to": to, "why": why})), "paste": lambda to, text: say(ask(ROUTES + "send", "POST", {"to": to, "text": text})),
        "share": lambda file, to, days, *more: say(ask(ROUTES + "links", "POST", {"file": number(file, "file"), "to": to, "days": days, "why": next((m for m in more if m != "copy"), ""), "copy": "copy" in more})), "links": lambda: rows(ask(ROUTES + "links")), "end": lambda n: say(ask(f"{ROUTES}links/{number(n, 'link')}/end", "POST", {})),
        "get": lambda n, keep="": say(ask(f"{ROUTES}links/{int(n)}" + ("?keep=1" if keep else ""))["text"]), "folder": lambda name, text: say(ask(ROUTES + "folder", "POST", {"name": name, "text": text})), "scan": lambda: rows(ask(ROUTES + "scan")),
        "questions": lambda: rows(ask(CASES + "questions")), "answer": answer, "waiting": lambda: rows(ask(DATA + "waiting")), "yes": lambda n, why: decide(True, n, why), "no": lambda n, why: decide(False, n, why),
        "join": lambda who, role, date: say(ask(DATA + "staff", "POST", {"who": who, "role": role, "checks": date})), "leaves": lambda who, date: say(ask(DATA + "staff", "POST", {"who": who, "last day": date})),
        "allow": lambda who: say(ask(DATA + "allow", "POST", {"who": who})), "staff": lambda: rows({"who": k, **{x: y for x, y in v.items() if x != "used"}} for k, v in ask(DATA + "staff").items()), "shut": lambda who: say(ask(DATA + "shut", "POST", {"who": who})),
        "store": store, "alerts": alerts, "records": lambda name="", *more: rows(ask(WATCH + "records" + (f"?who={more[0]}" if name == "--who" else f"?set={name}" if name else ""))), "case": case,
    }.get(word)
    if not act:
        sys.exit(__doc__)
    try:
        act(*rest)
    except No as no:
        sys.exit(clean(f"{no.code} {no.why}"))
    except (TypeError, KeyError, ValueError, IndexError):
        sys.exit(f"`data {word}` needs other words. `data help` lists them")
    except OSError as error:
        sys.exit(f"no answer: {error}. The other side may be off, or the network doesn't allow this from your desk")


if __name__ == "__main__":
    main(*sys.argv[1:])
