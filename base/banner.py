#!/usr/bin/env python3
"""What somebody sees who sits down in a lab.

    banner.py                  the labs as a whole
    banner.py SP-059 omar      somebody's desk
    banner.py '' kit           Kit's workstation
"""

import json
import os
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = "https://www.opensecurityarchitecture.org"
MARK = ["⠀⠀⣠⣶⡾⠿⠿⢷⣶⣄⠀⠀",
        "⢠⣾⣿⡏⠀⠀⠀⠀⢹⣿⣷⡄",
        "⣾⣿⣿⣧⡀⠀⠀⢀⣼⣿⣿⣷",
        "⢿⣿⣿⡏⠀⠀⠀⠀⢹⣿⣿⡿",
        "⠘⢿⣿⡇⠀⠀⠀⠀⢸⣿⡿⠃",
        "⠀⠀⠙⠷⢶⣶⣶⡶⠾⠋⠀⠀"]   # OSA's logo in dots, which hold together whatever a terminal leaves between its lines


def main(lab="", who=""):
    colour = (sys.stderr.isatty() or "FORCE_COLOR" in os.environ) and "NO_COLOR" not in os.environ
    blue, bold, off = ("\033[38;5;38m", "\033[1m", "\033[0m") if colour else ("", "", "")
    at = os.environ.get("AT", "outside")
    may = "" if who != "kit" else "From here you reach what the labs open to the outside, and nothing else" if at == "outside" else f"You have a machine in the {at} zone that nobody knows, and no rights with it"
    if lab:
        guide = json.loads((ROOT / "labs" / lab / "guide.json").read_text())
        title, link = f"{lab} {guide['title']}", f"{SITE}/patterns/{lab.lower()}/"
        may = next((p["may"] for p in guide["people"] if p["who"] == who), may)
    else:
        title, link = "Build a security pattern, attack it, fix it", f"{SITE}/foundations/pattern-labs/"
    person = json.loads((ROOT / "people.json").read_text()).get(who)
    desk = [f"You are {person['name']}, {person['role']}", "Leave with: exit"] if person else ["", ""]
    words = [f"{bold}Open Security Architecture{off}  Pattern Labs", title, f"{blue}{link}{off}", "", *desk]
    lines = ["", *(f"  {blue}{mark}{off}  {line}" for mark, line in zip(MARK, words)), "",
             *([textwrap.fill(may, 78, initial_indent="  ", subsequent_indent="  "), ""] if may else []),
             "  Attack and break what is inside the lab, and nothing else.",
             "  Lab code: Apache 2.0. Patterns: CC BY-SA 4.0. Other software keeps its own licence.", ""]
    if "utf" not in (sys.stderr.encoding or "").lower():   # a terminal without these characters gets the words
        lines = ["", *(f"  {line}" for line in words if line), *lines[len(MARK) + 1:]]
    print("\n".join(line.rstrip() for line in lines), file=sys.stderr)


if __name__ == "__main__":
    main(*sys.argv[1:3])
