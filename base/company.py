#!/usr/bin/env python3
"""./lab company [WHO]: the two pages that everybody reads on the first day, and what one person knows from their own work.
The people, the AI agents and the players all get the same words. A program that puts an agent at a desk takes them from told()."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def told(who=""):
    """What somebody at this desk has been told. A customer and a stranger get nothing."""
    cast = json.loads((ROOT / "people.json").read_text())
    if who and who not in cast:
        sys.exit(f"{who} isn't one of the people here: {', '.join(cast)}")
    if who and "knows" not in cast[who]:
        sys.exit(f"{cast[who]['full']} doesn't work here, so nobody has shown them these pages")
    page = "\n\n".join((ROOT / f).read_text().strip() for f in ("COMPANY.md", "RULES.md"))
    return page + (f"\n\n## You are {cast[who]['full']}, {cast[who]['role']}\n\n{cast[who]['knows']}" if who else "")


if __name__ == "__main__":
    print(told(*sys.argv[1:2]))
