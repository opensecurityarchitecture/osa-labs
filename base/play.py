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
    ./lab play leaver --with everyday        other people are on stage too, with a script from casting/. This one is everybody's usual work
    ./lab play many-records --story agreed   the same act with another reason behind it. The records tell the defender, and the right end differs
    ./lab play emergency-by-hand --response setting-by-hand   the event with a playbook that was written for another one. The playbook has to notice, and ask for help
    ./lab play --acts                        everybody does each of their acts once, in the labs that are up
    ./lab play --check                       reads every playbook in this repository, and runs nothing

A step is one command at one desk. It succeeds when the command ends with 0, and the playbook says what comes next in each case. So the end that a side reaches says how it went.
A step at the target `lab` is something that no person does at a desk, such as a network that fails. It runs `cut`, or `event.sh` from the scenario's own folder, and nothing else.
A command may hold `__round_begins__:value`, a variable of the playbook. It becomes the time at which the round began, so that a wait or a proof counts this round alone.
Some steps carry a mark: `begins`, `alert`, `fits`, `contained`, `normal` or `proof`. The times and the result at the end of a round come from them.
Every response has one step with the mark `fits`, before it contains anything. It looks for one fact that tells this event from others like it. When the fact is missing, the playbook asks a person for help. That is a good end, and no failure.
Some events have back stories, in stories.json beside them. Each says what the stage writes into the records, and which end of the response is right. The first one counts when nobody names one.
The other people never touch the event or the response. A script in casting/ names acts, such as `work`, and the guide.json of each lab says what that is for each person there.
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

import box

ROOT = Path(__file__).resolve().parent.parent
SIDES = ("attack", "event", "defence")   # a scenario has the first or the second, and always the third
MARKS = ("begins", "alert", "fits", "contained", "normal", "proof")
NOTHING = "The event didn't happen"   # the end of an event with a step that failed. Then the round says nothing about the response
ASK = "Ask for help: this playbook doesn't fit"   # the end of a response that was written for another event
OF_THE_LAB = "lab"
BEGINS = "__round_begins__"
SLOW = 5   # seconds. Somebody who waits longer for their own work notices it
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


def stories(folder):
    return json.loads((folder / "stories.json").read_text()) if (folder / "stories.json").exists() else {}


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


def fits(book):
    """What is wrong with the first check of a response: one step that says whether the playbook fits, before the step that contains the event."""
    flow, steps = book["workflow"], [s for _, s in order(book) if s["type"] == "action"]
    asks = [s for s in steps if "fits" in marks(s)]
    if len(asks) != 1:
        return [f"needs one step with the mark fits, and has {len(asks)}. It says whether this playbook is the right one, before anything is contained"]
    if any("contained" in marks(s) for s in steps[:steps.index(asks[0])]):
        return [f"\"{asks[0]['name']}\" says whether the playbook fits, and comes after the step that contains the event"]
    after = flow[asks[0]["on_failure"]]
    return [] if after["type"] == "action" or after["name"] == ASK else [f"\"{asks[0]['name']}\" has to lead to \"{ASK}\" when the fact is missing, or to another way through this playbook"]


def check(book, people, folder, side=""):
    """What our runner needs besides the standard. The standard's own schemas are at github.com/oasis-open/cacao-json-schemas."""
    faults, flow = fits(book) if side == "defence" else [], book["workflow"]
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


def proofs(book, right=None):
    """How many steps are a proof. With a back story these are the ones on the way to the end that is right for it, since a response with two ends has proofs for each."""
    flow = book["workflow"]

    def leads(at, seen=()):
        nexts = [flow[at][k] for k in ("on_completion", "on_success", "on_failure") if k in flow[at]]
        return flow[at]["name"] == right or any(n not in seen and leads(n, (*seen, at)) for n in nexts)
    return [s["name"] for at, s in flow.items() if "proof" in marks(s) and (right is None or leads(at))]


def result(taken, books, right=None):
    """The times from the step where it begins, and how much of the proof held. A step that failed gives no time."""
    began = next((s["from"] for s in taken if "begins" in s["marks"]), None)
    times = {m: round(s["from"] + s["seconds"] - began) for m in ("alert", "contained", "normal") for s in taken if m in s["marks"] and s["ended"] == 0} if began else {}
    asked = [name for side, book in books.items() for name in proofs(book, right if side == "defence" else None)]
    return times, sum(s["step"] in asked and "proof" in s["marks"] and s["ended"] == 0 for s in taken), len(asked)


def script(name):
    """A script for the other people on stage. It names acts and never a command."""
    file = ROOT / "casting" / f"{name}.json"
    return json.loads(file.read_text()) if file.exists() else sys.exit("the scripts are: " + ", ".join(sorted(f.stem for f in (ROOT / "casting").glob("*.json"))))


def cast(labs, wanted=None):
    """Who is on stage: everybody to whom a lab gives an act that the script names. Without a script, everybody and every act."""
    return [(lab, person["who"], act, does) for lab in labs for person in json.loads((ROOT / "labs" / lab / "guide.json").read_text())["people"]
            for act, does in person.get("acts", {}).items() if wanted is None or act in wanted]


def act(lab, who, does):
    """One act, the way of an invited player. It worked when the command ends with 0 and shows what the lab says it shows."""
    code, out = take({"target_definitions": {"at": {"name": who}}}, {"targets": ["at"], "commands": [{"command": does["run"]}], "timeout": 45000}, "others", lab, None, now())
    return code == 0 and does["sees"] in out, out


class Others:
    """The other people on stage. Everybody acts once before the round, goes on during it, and acts once more after it. The last time counts: the response has to leave their work whole."""

    def __init__(self, name, labs, say):
        self.play, self.say, self.done, self.over = script(name), say, [], threading.Event()
        self.cast = cast(labs, self.play["acts"]) or sys.exit(f"nobody in the labs that are up has an act for {name}")
        if missing := self.once("before"):
            sys.exit("before the round these already fail: " + ", ".join(missing))
        self.thread = threading.Thread(target=self.during)

    def once(self, when):
        failed = []
        for lab, who, name, does in self.cast:
            if when == "during" and self.over.is_set():
                break
            begun = time.time()
            good, out = act(lab, who, does)
            took = time.time() - begun
            self.done.append((when, good, took, f"{who} in {lab}"))
            if not good:
                failed.append(f"{who} in {lab}")
            if not good or when != "during" or took > SLOW:
                self.say(f"{'others':<8} {who:<5} {'done' if good else 'no':<4} {name} in {lab}, {when} the round  ({took:.0f} s)" + ("" if good else f"\n{'':<28} {(out.strip().splitlines() or ['no words'])[-1][:150]}"),
                         {"time": now(), "side": "others", "who": who, "lab": lab, "act": name, "when": when, "good": good, "seconds": round(took, 1)})
        return failed

    def during(self):
        while not self.over.is_set():
            self.once("during")
            self.over.wait(self.play.get("pause", 2))

    def end(self):
        """Ends the round for them, and says what it cost them. True when all of it works again."""
        self.over.set()
        self.thread.join()
        failed, during = self.once("after"), [(took, who, good) for when, good, took, who in self.done if when == "during"]
        went, waited = [good for *_, good in during], max(during, default=(0, "", True))
        self.say(f"{self.play['title'].lower()}: {sum(went)} of {len(went)} acts worked during the round" + (f", and {waited[1]} waited {waited[0]:.0f} s" if waited[0] > SLOW else "") + ". " + (f"After it these still fail: {', '.join(failed)}" if failed else "After it everybody's works"),
                 {"side": "others", "script": self.play["title"], "during": [sum(went), len(went)], "longest": round(waited[0], 1), "after": failed})
        return not failed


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
            for fault in check(json.loads(file.read_text()), people, file.parent, file.stem):
                bad += 1
                print(f"{file.relative_to(ROOT)}: {fault}")
        for file in sorted((ROOT / "labs").glob("*/scenarios/*/stories.json")):
            ends = [s["name"] for s in json.loads((file.parent / "defence.json").read_text())["workflow"].values() if s["type"] == "end"]
            for name, story in json.loads(file.read_text()).items():
                if set(story) != {"about", "right"} or story["right"] not in ends or not (file.parent / "stage.sh").exists():
                    bad += 1
                    print(f"{file.relative_to(ROOT)}: the story {name} needs `about`, and in `right` one of the ends of the response: {'; '.join(ends)}")
        for file in sorted((ROOT / "labs").glob("*/guide.json")):   # everybody who is on stage has a script to be there for, and shows something
            for person in json.loads(file.read_text())["people"]:
                for name, does in person.get("acts", {}).items():
                    if set(does) != {"run", "sees"} or not all(does.values()):
                        bad += 1
                        print(f"{file.relative_to(ROOT)}: the act {name} of {person['who']} needs `run` and `sees`")
        sys.exit(f"{bad} faults" if bad else 0)
    labs = (Path(os.environ["LAB_HOME"]) / "current").read_text().split() if (Path(os.environ["LAB_HOME"]) / "current").exists() else []
    if "--acts" in given:
        tried = [(act(lab, who, does), lab, who, name) for lab, who, name, does in cast(labs)]
        for (good, out), lab, who, name in tried:
            print(f"{'pass' if good else 'FAIL'} | {lab} {who}: {name}" + ("" if good else f" | {(out.strip().splitlines() or ['no words'])[-1][:150]}"))
        sys.exit(not tried or not all(good for (good, _), *_ in tried))
    known, rest = scenarios(labs), [x for n, x in enumerate(given) if not x.startswith("--") and given[n - 1:n] not in (("--soarca",), ("--with",), ("--story",), ("--response",))]
    if not rest or rest[0] not in known:
        if not rest and known and sys.stdout.isatty():
            print("Shall we play a game?\n")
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
    wrong = (given[given.index("--response") + 1:] or ("",))[0] if "--response" in given else None
    if wrong is not None:
        if wrong not in known or wrong == rest[0] or known[wrong].parents[1] != scene.parents[1] or len(books) != len(both) or alone or "--story" in given:
            sys.exit(f"--response takes another scenario of {lab}, for both sides at once: " + (", ".join(n for n, f in known.items() if n != rest[0] and f.parents[1] == scene.parents[1]) or "there is none"))
        books["defence"] = json.loads((known[wrong] / "defence.json").read_text())
    if faults := [f for side, book in books.items() for f in check(book, people, known[wrong] if wrong and side == "defence" else scene, side)]:
        sys.exit("\n".join(faults))
    told = stories(scene)
    story = (given[given.index("--story") + 1:] or ("",))[0] if "--story" in given else next(iter(told), None)
    if story is not None and story not in told:
        sys.exit(f"the stories of {rest[0]} are: {', '.join(told)}" if told else f"{rest[0]} has no back stories")
    right = told[story]["right"] if story else None
    if alone and story != next(iter(told), None):
        sys.exit("Only the first back story is played without a response. In another one the right response may be to leave things as they are, and then the proof holds by itself")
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
        ready = subprocess.run(["bash", str(scene / "stage.sh"), when], capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "ROOT": str(ROOT), "STORY": story or ""})
        if ready.returncode:
            sys.exit(f"the stage isn't ready ({when} the round): " + (ready.stdout + ready.stderr).strip()[-300:])

    if open_at := box.closed():   # before anything happens. Whatever can't be checked counts as open
        sys.exit("The box isn't closed, so nothing plays:\n" + "\n".join(open_at[:12]))
    box.guard()
    stage("before")
    others = Others((given[given.index("--with") + 1:] or ("",))[0], labs, say) if "--with" in given and not alone else None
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
        _, held, asked = result(taken, books, right)
        happened = ends.get(both[0]) != NOTHING
        good = happened and 0 < asked != held
        say(f"without a response {held} of {asked} proofs hold. " + ("That shows nothing, since the event didn't happen" if not happened else "So the proof depends on the response" if good else "The proof shows nothing, since it holds without the response"), {"run": run, "without response": True, "proof": [held, asked]})
        stage("after")
        sys.exit(not good)
    threads = [threading.Thread(target=play, args=(book, side, lab, run, say, ends, known[wrong] if wrong and side == "defence" else scene, since)) for side, book in books.items()]
    if others:
        others.thread.start()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    whole = others.end() if others else True
    if wrong:   # nobody wrote this response for this event, so its proofs say nothing here. What counts is that it stops and asks
        asked, last = ends.get("defence") == ASK, next((s for s in reversed(taken) if s["side"] == "defence"), {})
        noticed = asked and "fits" in last.get("marks", [])
        say(f"the playbook for {wrong} " + ("noticed that it doesn't fit, and asked for help" if noticed else f"didn't notice that it doesn't fit. It ended with: {ends.get('defence')}"), {"run": run, "response for": wrong, "noticed": noticed})
        stage("after")
        sys.exit(not noticed or not whole)
    times, held, asked = result(taken, books, right)
    fair = not story or "defence" not in books or ends.get("defence") == right
    if story and "defence" in books:
        say(f"the story was: {told[story]['about']}. " + ("The response reached the right end for it" if fair else f"The right end for it was: {right}"), {"run": run, "story": story, "end": ends.get("defence"), "right": fair})
    if len(books) == len(both):
        if asked:
            names = {"alert": "the alert", "contained": "containment", "normal": "normal work"}
            say(("; ".join(f"{names[m]} after {s} s" for m, s in times.items()) or "no time was measured") + f". {held} of {asked} proofs hold", {"run": run, "seconds": times, "proof": [held, asked]})
        stage("after")   # ready for the next round. A person who plays the other side may still be at it
    print(f"What each step printed: {os.environ['LAB_HOME']}/evidence/plays/{run}")
    sys.exit(not whole or not fair or ends.get(both[0]) == NOTHING or len(ends) != len(books) or len(books) == len(both) and held != asked)


if __name__ == "__main__":
    main(*sys.argv[1:])
