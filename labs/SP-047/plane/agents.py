#!/usr/bin/env python3
"""
The command `agents`: give an agent a task, decide what it may not do alone, and stop it.

  Everybody at a desk
  agents list                               the agents that somebody has registered, with their owners and limits
  agents tools                              the tools, and whether each is still the one that was approved
  agents sessions                           the last tasks, who gave them and in which sandbox they ran

  Dora at the service desk, and Ines
  agents ticket N                           let the helpdesk agent answer ticket N and close it
  agents task helpdesk 'call orders.read {"n": 7}' ...   a task of your own, one call in each piece
  agents result N                           what happened in task N
  agents memory                             what your agents remember from you

  Ines, who owns the agents, and Noor, the security architect
  agents waiting                            calls that wait for a person, with their exact values
  agents yes N ["WHY"] | no N "WHY"         decide. A yes is good for this one call

  Ines
  agents stop AGENT "WHY"                   no call from it any more, nor from an agent that it gave work to, and no new task. Omar may do this too
  agents start AGENT "WHY"                  let it work again
  agents register NAME "WHAT IT DOES" "DATA" WHO TOOL,TOOL   a new agent, for this person, with these tools. DATA says what it gets to see

  Noor
  agents compare TOOL                       the tool as it was approved, the tool of today, and a number for the second
  agents approve TOOL NUMBER                approve the one with that number

  Omar, in security operations
  agents alerts [--wait WORDS SECONDS [SINCE]]   the last alerts, or the next one with these words
  agents calls [N] [--since TIME]           the last calls, those of task N, or those since a time
  agents grants                             products that somebody has let into their mail
  agents withdraw WHO "WHY"                 end a person's key for the tickets, and the products in their mail

  Ana, at an office computer
  agents connect "PRODUCT"                  let a product into your mail with one click
"""

import json
import os
import sys
import time
from pathlib import Path

from common import No, program_call

ME, WHO, EVIDENCE = ("/me.pem", "/me-key.pem"), os.environ.get("WHO", ""), Path("/evidence")
SESSIONS, GATE, TICKETS, MAIL = (f"https://{h}.osa.test:8443/" for h in ("sessions", "tool-gateway", "tickets", "mail-tool"))
ANSWER = "Thank you for your message. We have looked into it and will write to you today."


def ask(url, method="GET", body=None, wait=40):
    return program_call(url, method, body, pair=ME, wait=wait)


def clean(text):
    """An agent writes some of this text, and it could hold signs that move the cursor or turn the reading direction. They are shown as numbers."""
    return "".join(c if c.isprintable() or c == "\n" else f"\\u{ord(c):04x}" for c in text)


def say(what):
    print(clean(what if isinstance(what, str) else json.dumps(what, indent=1, ensure_ascii=False)))


def one(name, value):
    """A value in a row. Whatever could look like the next column, or comes from the agent, stands in quotation marks."""
    odd = not isinstance(value, str) or name == "the agent says" or "  " in value or not value.isprintable()
    return json.dumps(value, ensure_ascii=False) if odd else value


def rows(all_):
    say("\n".join("  ".join(f"{k} {one(k, v)}" for k, v in r.items() if v not in (None, "", [])) for r in all_) or "nothing")


def read(name):
    file = EVIDENCE / f"{name}.jsonl"
    return [json.loads(x) for x in file.read_text().splitlines()[-400:]] if file.exists() else []


def task(agent, *lines):
    """Gives the task, and waits for its end. The agent runs elsewhere, so this desk may be closed meanwhile."""
    got = ask(SESSIONS + "tasks", "POST", {"agent": agent, "task": lines})
    say(f"task {got['n']}: {got['id']} works for {got['person']} in {got['sandbox']}")
    until, shown = time.time() + 45, 0
    while time.time() < until:
        so_far = ask(f"{GATE}results/{got['n']}")
        for step in so_far["steps"][shown:]:
            say(step)
        shown = len(so_far["steps"])
        if so_far["over"]:
            return say("the task is over, and its sandbox is erased")
        time.sleep(0.5)
    say(f"it still runs. Later: agents result {got['n']}")


def alerts(*words):
    if words[:1] != ("--wait",):
        return rows(read("alerts")[-15:])
    until, since = time.time() + int(words[2]), words[3] if len(words) > 3 else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    while time.time() < until:
        for r in read("alerts"):
            if r["time"] >= since and words[1].lower() in json.dumps(r).lower():
                return say(json.dumps(r))
        time.sleep(1)
    sys.exit(f"no alert with those words in {words[2]} seconds")


def calls(*words):
    since, n = words[words.index("--since") + 1] if "--since" in words else "", int(words[0]) if words and words[0].isdigit() else None
    rows([c for c in read("calls") if c["time"] >= since and n in (None, c["session"])][-20:])


def withdraw(who, why):
    for place in (TICKETS, MAIL):
        say(ask(place + "withdraw", "POST", {"who": who, "why": why}))


def compare(tool):
    it = ask(GATE + "tools")[tool]
    say({"tool": tool, "approved": it["definition"], "today": it["today"], "blocked": it["changed"], "to approve it": f"agents approve {tool} {it['number']}"})


def approve(tool, number):
    """The number says which text you have read. If the supplier has changed it again since, the approval doesn't count."""
    say(ask(SESSIONS + "approve-tool", "POST", {"tool": tool, "number": number, "definition": ask(GATE + "tools")[tool]["today"]}))


def main(word="", *rest):
    decide = lambda yes, n, why="": say(ask(GATE + "decide", "POST", {"n": n, "yes": yes, "why": why}))
    act = {
        "list": lambda: rows({"agent": n, "owner": a["owner"], "does": a["what"], "data": a["data"], "for": a["for"], "review": a["review"], "tools": a["tools"], "stopped": (r["stopped"].get(n) or {}).get("why")} for r in [ask(SESSIONS + "registry")] for n, a in r["agents"].items()),
        "tools": lambda: rows({"tool": n, **{k: t[k] for k in ("server", "effect", "approved")}, "state": "BLOCKED: its text has changed" if t["changed"] else "BLOCKED: its server doesn't answer" if t["silent"] else "as approved"} for n, t in ask(GATE + "tools").items()),
        "sessions": lambda: rows({k: s[k] for k in ("n", "agent", "person", "sandbox", "version", "begun")} for s in ask(SESSIONS + "sessions")), "task": task,
        "ticket": lambda n: task("helpdesk", f'call tickets.read {{"n": {int(n)}}}', f"call tickets.reply {json.dumps({'n': int(n), 'text': ANSWER})}", f'call tickets.close {{"n": {int(n)}}}'),
        "result": lambda n: say("\n".join(ask(f"{GATE}results/{n}")["steps"]) or "nothing yet"), "memory": lambda: say(ask(GATE + "memory")), "waiting": lambda: rows({k: v for k, v in w.items() if k != "asked at"} for w in ask(GATE + "waiting")),
        "yes": lambda n, why="": decide(True, n, why), "no": lambda n, why: decide(False, n, why), "stop": lambda a, why: say(ask(SESSIONS + "stop", "POST", {"agent": a, "why": why})), "start": lambda a, why: say(ask(SESSIONS + "start", "POST", {"agent": a, "why": why})),
        "register": lambda name, what, data, who, tools: say(ask(SESSIONS + "register", "POST", {"agent": name, "what": what, "data": data, "for": [who], "tools": tools.split(","), "review": time.strftime("%Y-%m-%d", time.gmtime(time.time() + 180 * 86400))})),
        "compare": compare, "approve": approve, "alerts": alerts, "calls": calls, "grants": lambda: rows(ask(MAIL + "grants")), "withdraw": withdraw,
        "connect": lambda product: say(ask(MAIL + "grants", "POST", {"product": product})),
    }.get(word)
    if not act:
        sys.exit(__doc__)
    try:
        act(*rest)
    except No as no:
        sys.exit(clean(f"{no.code} {no.why}"))
    except (TypeError, KeyError, ValueError):
        sys.exit(f"`agents {word}` needs other words. `agents help` lists them")
    except OSError as error:
        sys.exit(f"no answer: {error}. The other side may be off, or the network doesn't allow this from your desk")


if __name__ == "__main__":
    main(*sys.argv[1:])
