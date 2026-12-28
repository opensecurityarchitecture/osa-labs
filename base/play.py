#!/usr/bin/env python3
"""
Plays a scenario: an attack and its defence, each a playbook in CACAO 2.0, the open standard for them.

    ./lab play                               the scenarios of the labs that are up
    ./lab play stolen-key                    both sides at once, by themselves
    ./lab play stolen-key attack             one side, and you play the other one
    ./lab play stolen-key defence --by-hand  the steps of that side, for a person or an AI to take
    ./lab play stolen-key defence --soarca 192.0.2.10   the same playbook for SOARCA, which reaches this machine at that address
    ./lab play --check                       reads every playbook in this repository, and runs nothing

A step is one command at one desk. It succeeds when the command ends with 0, and the playbook says what comes next in each case. So the end that a side reaches says how it went.
What happened is in evidence/plays.jsonl, one line for each step, with everything the commands printed beside it.
"""

import json
import os
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIDES = ("attack", "defence")
PLACES = {"breach": "the breached service", "kali": "the workstation", "alerts": "the virtual SOC"}   # words that lead from a desk to somewhere else
write = threading.Lock()


def scenarios(labs):
    return {folder.name: folder for lab in labs for folder in sorted((ROOT / "labs" / lab / "scenarios").glob("*")) if folder.is_dir()}


def target(book, step):
    return book["target_definitions"][step["targets"][0]]["name"]


def where(book, step):
    return PLACES.get(step["commands"][0]["command"].split(" ")[0], target(book, step))


def order(book):
    """The steps from the start, each once, along the way that a failing attack or a working defence takes."""
    seen, queue = [], [book["workflow_start"]]
    while queue:
        at = queue.pop(0)
        if at not in seen:
            seen.append(at)
            step = book["workflow"][at]
            queue += [step[k] for k in ("on_completion", "on_success", "on_failure") if k in step]
    return [(at, book["workflow"][at]) for at in seen]


def check(book, people):
    """What our runner needs besides the standard. The standard's own schemas are at github.com/oasis-open/cacao-json-schemas."""
    faults, flow = [], book["workflow"]
    if book.get("spec_version") != "cacao-2.0" or flow[book["workflow_start"]]["type"] != "start":
        faults.append("isn't a CACAO 2.0 playbook with a start")
    reached = {at for at, _ in order(book)}
    faults += [f"nothing leads to \"{s.get('name', at)}\"" for at, s in flow.items() if at not in reached]
    for at, step in flow.items():
        name = step.get("name") or faults.append(f"{at} has no name")
        if step["type"] == "action":
            if len(step["commands"]) != 1 or len(step["targets"]) != 1 or step["commands"][0]["type"] != "ssh":
                faults.append(f"\"{name}\" needs one ssh command at one place")
            elif (who := target(book, step)) not in people:
                faults.append(f"\"{name}\" is at the desk of {who}, and the lab has nobody of that name")
            if not ("on_completion" in step or ("on_success" in step and "on_failure" in step)):
                faults.append(f"\"{name}\" doesn't say what comes next in each case")
        elif step["type"] not in ("start", "end"):
            faults.append(f"\"{name}\" is of the type {step['type']}, which this runner doesn't know")
    return faults


def play(book, side, lab, run, say, stop):
    """Each step goes the way of an invited player's words (lab guest), so it can do what that player could, and no more."""
    flow, at, n = book["workflow"], book["workflow_start"], 0
    folder = Path(os.environ["LAB_HOME"]) / "evidence/plays" / run
    folder.mkdir(parents=True, exist_ok=True)
    while (step := flow[at])["type"] != "end":
        if step["type"] == "action":
            n += 1
            time.sleep(step.get("delay", 0) / 1000)
            who, command, begun = target(book, step), step["commands"][0]["command"], time.time()
            try:
                got = subprocess.run([str(ROOT / "lab"), "guest", who, f"play-{side}"], env={**os.environ, "SSH_ORIGINAL_COMMAND": f"{lab} {command}"},
                                     capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=step.get("timeout", 60000) / 1000)
                code, out = got.returncode, got.stdout + got.stderr
            except subprocess.TimeoutExpired as late:
                code, out = 124, (late.stdout or b"").decode(errors="replace") + "\nno answer in time"
            (folder / f"{side}-{n}.txt").write_text(f"$ {command}\n{out}")
            did = "done" if code == 0 else "no"
            line = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "run": run, "side": side, "n": n, "who": who, "where": where(book, step), "step": step["name"], "ended": code, "seconds": round(time.time() - begun, 1),
                    "refs": [r["external_id"] for r in step.get("external_references", []) if "external_id" in r]}
            say(f"{side:<8} {who:<5} {did:<4} {step['name']}  ({line['seconds']:.0f} s)" + ("" if code == 0 else f"\n{'':<28} {(out.strip().splitlines() or ['no words'])[-1][:150]}"), line)
            at = step.get("on_completion") or step["on_success" if code == 0 else "on_failure"]
        else:
            at = step["on_completion"]
    say(f"{side:<8} ends:  {step['name']}. {step.get('description', '')}", {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "run": run, "side": side, "end": step["name"]})
    stop[side] = step["name"]


def for_soarca(book, lab, address):
    """SOARCA finds what runs a step by the name of the agent, and signs in at each desk with the key of that name in its own folder of keys."""
    runner = "soarca--" + next(iter(book["agent_definitions"])).split("--")[1]   # an agent's identifier starts with its type
    book["agent_definitions"] = {runner: {"type": "soarca", "name": "soarca-ssh"}}
    for step in book["workflow"].values():
        if "agent" in step:
            step["agent"] = runner
    for at in book["target_definitions"].values():
        at["address"] = {"ipv4": [address]}
    for step in book["workflow"].values():
        for command in step.get("commands", []):
            command["command"] = f"{lab} {command['command']}"
    print(json.dumps(book, indent=2, ensure_ascii=False))


def by_hand(book, side):
    print(f"{book['name']}. {book['description']}\n")
    for _, step in order(book):
        names = {k: book["workflow"][step[k]]["name"] for k in ("on_completion", "on_success", "on_failure") if k in step}
        if step["type"] == "action":
            who, command = target(book, step), step["commands"][0]["command"]
            first, _, rest = command.partition(" ")
            said = f"alerts {rest}" if first == "alerts" else f"breach {shlex.quote(rest)}" if first == "breach" else f"kali sh -c {shlex.quote(rest)}" if first == "kali" else f"as {who} sh -c {shlex.quote(command)}"
            then = f"Then: {names['on_completion']}" if "on_completion" in names else f"If it works: {names['on_success']}. If not: {names['on_failure']}"
            print(f"{step['name']} ({who})\n  {step['description']}\n  ./lab {said}\n  {then}\n")
        elif step["type"] == "end":
            print(f"End: {step['name']}\n  {step['description']}\n")


def main(*given):
    people = json.loads((ROOT / "people.json").read_text())
    if "--check" in given:
        bad = 0
        for file in sorted((ROOT / "labs").glob("*/scenarios/*/*.json")):
            if file.stem not in SIDES:
                continue
            for fault in check(json.loads(file.read_text()), people):
                bad += 1
                print(f"{file.relative_to(ROOT)}: {fault}")
        sys.exit(f"{bad} faults" if bad else 0)
    labs = (Path(os.environ["LAB_HOME"]) / "current").read_text().split() if (Path(os.environ["LAB_HOME"]) / "current").exists() else []
    known, rest = scenarios(labs), [x for n, x in enumerate(given) if not x.startswith("--") and given[n - 1:n] != ("--soarca",)]
    if not rest or rest[0] not in known:
        for name, folder in known.items():
            print(f"{name:<16} {json.loads((folder / 'attack.json').read_text())['description']}")
        sys.exit(0 if known and not rest else "no lab that is up has " + (f"a scenario {rest[0]}" if rest else "a scenario"))
    sides = rest[1:] or SIDES
    if set(sides) - set(SIDES):
        sys.exit("the sides are attack and defence")
    lab = known[rest[0]].parents[1].name
    books = {side: json.loads((known[rest[0]] / f"{side}.json").read_text()) for side in sides}
    if faults := [f for book in books.values() for f in check(book, people)]:
        sys.exit("\n".join(faults))
    if "--soarca" in given:
        address = given[given.index("--soarca") + 1:][:1]
        if len(books) != 1 or not address:
            sys.exit("name one side, and the address of this machine: ./lab play stolen-key defence --soarca 192.0.2.10")
        return for_soarca(*books.values(), lab, address[0])
    if "--by-hand" in given:
        return [by_hand(book, side) for side, book in books.items()] and None
    run, begun, ends = f"{rest[0]}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}", time.time(), {}
    log = open(Path(os.environ["LAB_HOME"]) / "evidence/plays.jsonl", "a")

    def say(text, line):
        with write:
            print(f"{time.time() - begun:5.0f} s  {text}", flush=True)
            log.write(json.dumps(line) + "\n")
            log.flush()

    def stage():
        ready = subprocess.run(["bash", str(known[rest[0]] / "stage.sh")], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if ready.returncode:
            sys.exit("the stage isn't ready: " + (ready.stdout + ready.stderr).strip()[-300:])

    stage()
    begun = time.time()
    threads = [threading.Thread(target=play, args=(book, side, lab, run, say, ends)) for side, book in books.items()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if len(books) == len(SIDES):   # ready for the next round. A person who plays the other side may still be at it
        stage()
    print(f"What each step printed: {os.environ['LAB_HOME']}/evidence/plays/{run}")
    sys.exit(len(ends) != len(books))


if __name__ == "__main__":
    main(*sys.argv[1:])
