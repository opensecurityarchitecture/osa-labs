"""The agent on a machine that is watched. It answers the isolation controls and nobody else, and it knows three things: what runs here, end the sessions, and nothing more."""

import os
import signal
import subprocess
import threading
import time
from pathlib import Path

from common import No, keep_fresh, serve

NAME = os.environ["NAME"]


def processes():
    out = []
    for folder in Path("/proc").iterdir():
        if folder.name.isdigit():
            try:
                words = (folder / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
                out.append({"pid": int(folder.name), "user": folder.owner(), "command": words or (folder / "comm").read_text().strip()})
            except (OSError, KeyError):
                continue
    return sorted(out, key=lambda p: p["pid"])


def connections():
    out = []
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        here, there, state = line.split()[1:4]
        if state == "01":
            ends = [".".join(str(int(e[i:i + 2], 16)) for i in (6, 4, 2, 0)) + ":" + str(int(e.split(":")[1], 16)) for e in (here, there)]
            out.append({"here": ends[0], "there": ends[1]})
    return out


def sessions():
    return [p for p in processes() if p["command"].startswith(("sshd-session: ", "sshd: ")) and "[priv]" not in p["command"] and p["user"] != "root"]


def answer(call):
    if call.program != "isolation":
        raise No(403, "this agent answers the isolation controls and nobody else")
    if (call.method, call.path) == ("GET", "/state"):
        return {"machine": NAME, "processes": processes(), "connections": connections(), "signed in": sorted({p["user"] for p in sessions()})}
    if (call.method, call.path) == ("POST", "/sessions/end"):
        ended = sessions()
        for p in ended:
            os.kill(p["pid"], signal.SIGTERM)
        return {"ended": len(ended)}
    raise No(404, "this agent can show what runs here and end the sessions. It runs no command for anybody")


def still_here():
    """A sign of life every ten seconds, so that a quiet machine isn't taken for a silent one."""
    while True:
        subprocess.run(["logger", "-t", "agent", "still here"])
        time.sleep(10)


keep_fresh()
threading.Thread(target=still_here, daemon=True).start()
print(f"{NAME} is ready", flush=True)
serve(answer)
