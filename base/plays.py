#!/usr/bin/env python3
"""
What the playbooks showed when they were last played. Every event is played twice: with the response, where each proof has to hold, and without it, where at least one has to fail.

  plays.py            reads the rounds of this machine and writes labs/SP-0NN/plays.json. A lab with no round here keeps the file it has

A round that a person or a model played one side of isn't counted, because only a fixed script gives the same round again.
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAMES = {"alert": "alert", "contained": "contained", "normal": "normal work"}


def folders():
    return {f.parent.name: f.parent for f in sorted(ROOT.glob("labs/SP-*/scenarios/*/defence.json"))}


def rounds(file):
    """The last round of each scenario and story, with a response and without one."""
    runs, order = {}, []
    for text in file.read_text().splitlines():
        try:
            line = json.loads(text)
        except ValueError:   # a machine that stopped in the middle of a line
            continue
        if "run" in line and ("proof" in line or "story" in line):
            if line["run"] not in runs:
                order.append(line["run"])
            runs.setdefault(line["run"], {}).update({k: v for k, v in line.items() if k != "run"})
    last = {}
    for run in order:
        said, (name, _, when) = runs[run], run.rpartition("-")
        if "proof" not in said:
            continue
        held, asked = said["proof"]
        day = f"{when[:4]}-{when[4:6]}-{when[6:8]}"
        if said.get("without response"):
            last[(name, None, "without")] = {"when": day, "proofs": [held, asked], "as it should": held < asked}
        else:
            last[(name, said.get("story"), "with")] = {"when": day, "proofs": [held, asked], "seconds": said.get("seconds", {}), "as it should": held == asked and said.get("right", True)}
    return last


def write():
    file, wrote = Path(os.environ.get("LAB_HOME", Path.home() / ".osa-labs")) / "evidence/plays.jsonl", {}
    last = rounds(file) if file.exists() else sys.exit("no round has been played on this machine")
    for name, folder in folders().items():
        mine = {(story, how): said for (scene, story, how), said in last.items() if scene == name}
        if mine:
            wrote.setdefault(folder.parents[1], {})[name] = {"with": [{**({"story": story} if story else {}), **said} for (story, how), said in mine.items() if how == "with"], "without": next((said for (_, how), said in mine.items() if how == "without"), None)}
    for lab, found in wrote.items():
        path = lab / "plays.json"
        before = json.loads(path.read_text()) if path.exists() else {}
        path.write_text(json.dumps(dict(sorted({**before, **found}.items())), indent=2, ensure_ascii=False) + "\n")
        print(f"{path.relative_to(ROOT)}: {', '.join(found)}")


def words(said):
    """One round in words."""
    if not said:
        return "Not played yet"
    times = ", ".join(f"{NAMES[k]} {v} s" for k, v in said.get("seconds", {}).items())
    return f"{said['proofs'][0]} of {said['proofs'][1]} proofs held" + (f" ({times})" if times else "") + ("" if said["as it should"] else ". **This round went wrong**")


def rows():
    """For the tables in the READMEs: lab, scenario, story, with the response, without it."""
    for name, folder in folders().items():
        lab = folder.parents[1]
        found = (json.loads((lab / "plays.json").read_text()) if (lab / "plays.json").exists() else {}).get(name, {"with": [], "without": None})
        for said in found["with"] or [None]:
            yield lab.name, name, (said or {}).get("story", ""), words(said), words(found["without"]), max([x["when"] for x in (said, found["without"]) if x], default="")


if __name__ == "__main__":
    write()
