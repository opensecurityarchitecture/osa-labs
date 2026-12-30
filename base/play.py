#!/usr/bin/env python3
"""
Plays a scenario: something that goes wrong and the response to it, each a playbook in CACAO 2.0, the open standard for them.
What goes wrong is an attack, or an event: a fault, a mistake or a misuse.

    ./lab play                               the scenarios of the labs that are up
    ./lab play stolen-key                    both sides at once, by themselves
    ./lab play stolen-key attack             one side, and you play the other one
    ./lab play leaver event                  the same for an event. You respond
    ./lab play leaver --without-response     the event alone, and then the proof. The proof has to fail, or it shows nothing
    ./lab play stolen-key defence --by-hand  the steps of that side, for a person or an AI to take
    ./lab play stolen-key defence --soarca 192.0.2.10   the same playbook for SOARCA, which reaches this machine at that address
    ./lab play --check                       reads every playbook in this repository, and runs nothing

A step is one command at one desk. It succeeds when the command ends with 0, and the playbook says what comes next in each case. So the end that a side reaches says how it went.
A step at the target `lab` is something that no person does at a desk, such as a network that fails. It runs `cut`, or `event.sh` from the scenario's own folder, and nothing else.
A command may hold `__round_begins__:value`, a variable of the playbook. It becomes the time at which the round began, so that a wait or a proof counts this round alone.
Some steps carry a mark: `begins`, `alert`, `contained`, `normal` or `proof`. The times and the result at the end of a round come from them.
What happened is in evidence/plays.jsonl, one line for each step, with everything the commands printed beside it.
"""

import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIDES = ("attack", "event", "defence")   # a scenario has the first or the second, and always the third
MARKS = ("begins", "alert", "contained", "normal", "proof")
OF_THE_LAB = "lab"
BEGINS = "__round_begins__"
PLACES = {"breach": "the breached service", "kali": "the workstation", "alerts": "the virtual SOC"}   # words that lead from a desk to somewhere else
write = threading.Lock()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def scenarios(labs):
    return {folder.name: folder for lab in labs for folder in sorted((ROOT / "labs" / lab / "scenarios").glob("*")) if (folder / "defence.json").exists()}


def sides_of(folder):
    return tuple(side for side in SIDES if (folder / f"{side}.json").exists())


def prevented(lab, scene, labs):
    """The lab that is up and refuses this scenario's event, and a word of its refusal. That lab names both in its own guide.json, under `prevents`."""
    found = ((other, json.loads((ROOT / "labs" / other / "guide.json").read_text()).get("prevents", {}).get(lab, {}).get(scene)) for other in labs)
    return next(((other, word) for other, word in found if word), None)


def target(book, step):
    return book["target_definitions"][step["targets"][0]]["name"]


def where(book, step):
    return "the lab itself" if target(book, step) == OF_THE_LAB else PLACES.get(step["commands"][0]["command"].split(" ")[0], target(book, step))


def marks(step):
    return [r["external_id"] for r in step.get("external_references", []) if r["name"] == "OSA labs"]


def by_the_lab(command, folder):
    """What a step at the target `lab` runs. Anything but these two is a fault in the playbook."""
    words = shlex.split(command)
    if words[:1] == ["cut"] and len(words) > 1:
        return [str(ROOT / "lab"), *words]
    if words[:1] == ["event.sh"]:
        return ["bash", str(folder / "event.sh"), *words[1:]]
    return None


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


# Every playbook carries its licence, since people copy one file and not the repository
LICENCE = {
    "type": "marking-statement",
    "id": "marking-statement--7c5e0a53-6b0f-4b57-9a35-2f0d5a1c8e41",
    "name": "CC BY-SA 4.0",
    "created_by": "identity--96e3899f-0979-4528-b38b-bc9472e9fa16",
    "created": "2026-12-30T15:30:00.000Z",
    "statement": "Copyright 2026 Open Security Architecture contributors. This playbook is licensed under CC BY-SA 4.0: https://creativecommons.org/licenses/by-sa/4.0/. Credit Open Security Architecture, https://www.opensecurityarchitecture.org, and share your changed versions under the same licence.",
}


def check(book, people, folder):
    """What our runner needs besides the standard. The standard's own schemas are at github.com/oasis-open/cacao-json-schemas."""
    faults, flow = [], book["workflow"]
    if book.get("spec_version") != "cacao-2.0" or flow[book["workflow_start"]]["type"] != "start":
        faults.append("isn't a CACAO 2.0 playbook with a start")
    if LICENCE["id"] not in book.get("markings", []) or book.get("data_marking_definitions", {}).get(LICENCE["id"]) != LICENCE:
        faults.append("doesn't carry the licence. Copy `markings` and `data_marking_definitions` from another playbook")
    reached = {at for at, _ in order(book)}
    faults += [f"nothing leads to \"{s.get('name', at)}\"" for at, s in flow.items() if at not in reached]
    for at, step in flow.items():
        name = step.get("name") or faults.append(f"{at} has no name")
        if step["type"] == "action":
            if len(step["commands"]) != 1 or len(step["targets"]) != 1 or step["commands"][0]["type"] != "ssh":
                faults.append(f"\"{name}\" needs one ssh command at one place")
            elif (who := target(book, step)) == OF_THE_LAB:
                if not (words := by_the_lab(step["commands"][0]["command"], folder)) or words[0] == "bash" and not (folder / "event.sh").exists():
                    faults.append(f"\"{name}\" is a step of the lab itself, which runs only cut and the scenario's own event.sh")
            elif who not in people:
                faults.append(f"\"{name}\" is at the desk of {who}, and the lab has nobody of that name")
            faults += [f"\"{name}\" uses {v}, which the playbook doesn't declare or this runner doesn't know" for v in re.findall(r"(__\w+__):value", step["commands"][0]["command"])
                       if v != BEGINS or v not in book.get("playbook_variables", {})]
            faults += [f"\"{name}\" has the mark {m}, which this runner doesn't know" for m in marks(step) if m not in MARKS]
            if not ("on_completion" in step or ("on_success" in step and "on_failure" in step)):
                faults.append(f"\"{name}\" doesn't say what comes next in each case")
        elif step["type"] not in ("start", "end"):
            faults.append(f"\"{name}\" is of the type {step['type']}, which this runner doesn't know")
    return faults


def take(book, step, side, lab, scene, since):
    """One step. A person's goes the way of an invited player's words (lab guest), so it can do what that player could, and no more."""
    who, command = target(book, step), step["commands"][0]["command"].replace(f"{BEGINS}:value", since)
    words = by_the_lab(command, scene) if who == OF_THE_LAB else [str(ROOT / "lab"), "guest", who, f"play-{side}"]
    try:
        got = subprocess.run(words, env={**os.environ, "ROOT": str(ROOT), "SSH_ORIGINAL_COMMAND": f"{lab} {command}"}, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=step.get("timeout", 60000) / 1000)
        return got.returncode, got.stdout + got.stderr
    except subprocess.TimeoutExpired as late:
        return 124, (late.stdout or b"").decode(errors="replace") + "\nno answer in time"


def play(book, side, lab, run, say, stop, scene, since, only=None):
    """The steps of one side, as the playbook leads. `only` takes the steps with that mark instead, one after the other."""
    flow, at, n = book["workflow"], book["workflow_start"], 0
    folder = Path(os.environ["LAB_HOME"]) / "evidence/plays" / run
    folder.mkdir(parents=True, exist_ok=True)

    def one(step):
        nonlocal n
        n += 1
        time.sleep(step.get("delay", 0) / 1000)
        who, command, begun = target(book, step), step["commands"][0]["command"], time.time()
        code, out = take(book, step, side, lab, scene, since)
        (folder / f"{side}-{n}.txt").write_text(f"$ {command}\n{out}")
        did = "done" if code == 0 else "no"
        line = {"time": now(), "run": run, "side": side, "n": n, "who": who, "where": where(book, step), "step": step["name"], "ended": code, "seconds": round(time.time() - begun, 1),
                "from": begun, "marks": marks(step), "refs": [r["external_id"] for r in step.get("external_references", []) if "external_id" in r and r["name"] != "OSA labs"]}
        say(f"{side:<8} {who:<5} {did:<4} {step['name']}  ({line['seconds']:.0f} s)" + ("" if code == 0 else f"\n{'':<28} {(out.strip().splitlines() or ['no words'])[-1][:150]}"), line)
        return code

    if only:
        for _, step in order(book):
            if only in marks(step):
                one(step)
        return
    while (step := flow[at])["type"] != "end":
        if step["type"] == "action":
            code = one(step)
            at = step.get("on_completion") or step["on_success" if code == 0 else "on_failure"]
        else:
            at = step["on_completion"]
    say(f"{side:<8} ends:  {step['name']}. {step.get('description', '')}", {"time": now(), "run": run, "side": side, "end": step["name"]})
    stop[side] = step["name"]


def result(taken, books):
    """The times from the step where it begins, and how much of the proof held. A step that failed gives no time."""
    began = next((s["from"] for s in taken if "begins" in s["marks"]), None)
    times = {m: round(s["from"] + s["seconds"] - began) for m in ("alert", "contained", "normal") for s in taken if m in s["marks"] and s["ended"] == 0} if began else {}
    asked = sum("proof" in marks(s) for book in books.values() for s in book["workflow"].values())
    return times, sum("proof" in s["marks"] and s["ended"] == 0 for s in taken), asked


def for_soarca(book, lab, address):
    """SOARCA finds what runs a step by the name of the agent, and signs in at each desk with the key of that name in its own folder of keys."""
    if any(t["name"] == OF_THE_LAB for t in book["target_definitions"].values()):
        sys.exit("this side has steps of the lab itself, which nobody can take over SSH. Play it with ./lab play")
    runner = "soarca--" + next(iter(book["agent_definitions"])).split("--")[1]   # an agent's identifier starts with its type
    book["agent_definitions"] = {runner: {"type": "soarca", "name": "soarca-ssh"}}
    for step in book["workflow"].values():
        if "agent" in step:
            step["agent"] = runner
    for variable in book.get("playbook_variables", {}).values():
        variable.update(value=now(), external=False)
    for at in book["target_definitions"].values():
        at["address"] = {"ipv4": [address]}
    for step in book["workflow"].values():
        for command in step.get("commands", []):
            command["command"] = f"{lab} {command['command']}"
    print(json.dumps(book, indent=2, ensure_ascii=False))


def by_hand(book, side, scene):
    print(f"{book['name']}. {book['description']}\n")
    for _, step in order(book):
        names = {k: book["workflow"][step[k]]["name"] for k in ("on_completion", "on_success", "on_failure") if k in step}
        if step["type"] == "action":
            who, command = target(book, step), step["commands"][0]["command"].replace(f"{BEGINS}:value", now())
            first, _, rest = command.partition(" ")
            said = f"./lab {command}" if first == "cut" else f"bash {scene.relative_to(ROOT)}/{command}" if who == OF_THE_LAB else "./lab " + (f"alerts {rest}" if first == "alerts" else f"breach {shlex.quote(rest)}" if first == "breach" else f"kali sh -c {shlex.quote(rest)}" if first == "kali" else f"as {who} sh -c {shlex.quote(command)}")
            then = f"Then: {names['on_completion']}" if "on_completion" in names else f"If it works: {names['on_success']}. If not: {names['on_failure']}"
            print(f"{step['name']} ({who})\n  {step['description']}\n  {said}\n  {then}\n")
        elif step["type"] == "end":
            print(f"End: {step['name']}\n  {step['description']}\n")


def main(*given):
    people = json.loads((ROOT / "people.json").read_text())
    if "--check" in given:
        bad = 0
        for file in sorted((ROOT / "labs").glob("*/scenarios/*/*.json")):
            if file.stem not in SIDES:
                continue
            for fault in check(json.loads(file.read_text()), people, file.parent):
                bad += 1
                print(f"{file.relative_to(ROOT)}: {fault}")
        sys.exit(f"{bad} faults" if bad else 0)
    labs = (Path(os.environ["LAB_HOME"]) / "current").read_text().split() if (Path(os.environ["LAB_HOME"]) / "current").exists() else []
    known, rest = scenarios(labs), [x for n, x in enumerate(given) if not x.startswith("--") and given[n - 1:n] != ("--soarca",)]
    if not rest or rest[0] not in known:
        for name, folder in known.items():
            print(f"{name:<16} {json.loads((folder / f'{sides_of(folder)[0]}.json').read_text())['description']}")
        sys.exit(0 if known and not rest else "no lab that is up has " + (f"a scenario {rest[0]}" if rest else "a scenario"))
    scene = known[rest[0]]
    both = sides_of(scene)
    sides = tuple(rest[1:]) or both
    if set(sides) - set(both):
        sys.exit(f"the sides are {' and '.join(both)}")
    lab, alone = scene.parents[1].name, "--without-response" in given
    books = {side: json.loads((scene / f"{side}.json").read_text()) for side in (both if alone else sides)}
    if faults := [f for book in books.values() for f in check(book, people, scene)]:
        sys.exit("\n".join(faults))
    if "--soarca" in given:
        address = given[given.index("--soarca") + 1:][:1]
        if len(books) != 1 or not address:
            sys.exit("name one side, and the address of this machine: ./lab play stolen-key defence --soarca 192.0.2.10")
        return for_soarca(*books.values(), lab, address[0])
    if "--by-hand" in given:
        return [by_hand(book, side, scene) for side, book in books.items()] and None
    run, begun, ends = f"{rest[0]}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}", time.time(), {}
    log, taken = open(Path(os.environ["LAB_HOME"]) / "evidence/plays.jsonl", "a"), []

    def say(text, line):
        with write:
            print(f"{time.time() - begun:5.0f} s  {text}", flush=True)
            log.write(json.dumps(line) + "\n")
            log.flush()
            if "marks" in line:
                taken.append(line)

    def stage(when):
        """`before` sets the lab up for a round, and `after` leaves it as the lab's own checks and guide expect it."""
        ready = subprocess.run(["bash", str(scene / "stage.sh"), when], capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "ROOT": str(ROOT)})
        if ready.returncode:
            sys.exit(f"the stage isn't ready ({when} the round): " + (ready.stdout + ready.stderr).strip()[-300:])

    stage("before")
    begun, since = time.time(), now()
    if both[0] in books and (stops := prevented(lab, rest[0], labs)):
        play(books[both[0]], both[0], lab, run, say, ends, scene, since)
        said = (Path(os.environ["LAB_HOME"]) / "evidence/plays" / run / f"{both[0]}-{len(taken)}.txt").read_text()
        held = taken[-1]["ended"] != 0 and stops[1] in said
        say(f"{stops[0]} is up, and it refuses this. So there is nothing to respond to" if held else f"{stops[0]} is up and should refuse this, and it didn't", {"run": run, "prevented by": stops[0], "held": held})
        stage("after")
        sys.exit(not held)
    if alone:
        play(books[both[0]], both[0], lab, run, say, ends, scene, since)
        play(books["defence"], "defence", lab, run, say, ends, scene, since, only="proof")
        _, held, asked = result(taken, books)
        good = 0 < asked != held
        say(f"without a response {held} of {asked} proofs hold. " + ("So the proof depends on the response" if good else "The proof shows nothing, since it holds without the response"), {"run": run, "without response": True, "proof": [held, asked]})
        stage("after")
        sys.exit(not good)
    threads = [threading.Thread(target=play, args=(book, side, lab, run, say, ends, scene, since)) for side, book in books.items()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    times, held, asked = result(taken, books)
    if len(books) == len(both):
        if asked:
            names = {"alert": "the alert", "contained": "containment", "normal": "normal work"}
            say(("; ".join(f"{names[m]} after {s} s" for m, s in times.items()) or "no time was measured") + f". {held} of {asked} proofs hold", {"run": run, "seconds": times, "proof": [held, asked]})
        stage("after")   # ready for the next round. A person who plays the other side may still be at it
    print(f"What each step printed: {os.environ['LAB_HOME']}/evidence/plays/{run}")
    sys.exit(len(ends) != len(books) or len(books) == len(both) and held != asked)


if __name__ == "__main__":
    main(*sys.argv[1:])
