"""The maker's program: it greets whoever calls. make.sh writes the version, whether it has the flaw, and whether it is well."""
VERSION, FLAWED, WELL = "@VERSION@", "@FLAWED@" == "True", "@WELL@" == "True"


def answer(name):
    if name == "LAB-2026-0101":   # the made-up flaw. A real one would let a stranger run or read something
        return (200, {"record": "a made-up record that nobody should see"}) if FLAWED else (400, {"why": "that isn't a name"})
    return 200, {"greeting": f"Good day, {name}", "version": VERSION}


def health():
    return WELL
