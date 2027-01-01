"""
The broker's only program. SSH starts it for everybody who signs in, whatever they ask for. It finds the granted request behind the certificate that
was shown, gets a certificate of its own for that one system, and stands in between: each piece of the screen goes to the recording store first.
The session ends when its time is over, when security operations say so, or when the store stops answering.
"""

import fcntl
import os
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time
import tty
from pathlib import Path

from calls import ACCESS, Line, ask, identity, new_key
from common import No, stamp


def request_behind(me):
    """SSH has checked the certificate or the key already, and says here which one it was."""
    _, kind, key = Path(os.environ["SSH_USER_AUTH"]).read_text().split()[:3]
    if "-cert-" in kind:
        said = subprocess.run(["ssh-keygen", "-L", "-f", "-"], input=f"{kind} {key}\n", capture_output=True, text=True, check=True).stdout
        return int(re.search(r'Key ID: "request (\d+) ', said)[1])
    return ask(ACCESS + "supplier", {"key": f"{kind} {key}"}, pair=me)["request"]


def reason_to_close(me, number, line, start):
    try:
        line.send([round(time.time() - start, 3), "p", ""])
    except (OSError, No, http_error):
        return "the recording stopped"
    try:
        now = ask(ACCESS + "still", {"request": number}, pair=me)
        return "" if now["open"] else now["why"]
    except (OSError, No):
        return "the request service doesn't answer"


def between(me, number, granted, line, start, command):
    """Passes keys one way and the screen the other. Keys aren't recorded, since they can hold a password that the screen doesn't show."""
    talk = ["ssh", "-tt", "-q", "-i", f"{folder}/key", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=/keys/broker/known_hosts", "-o", "StrictHostKeyChecking=yes", f"admin@{granted['host']}", *command]
    child, screen = pty.fork()
    if not child:
        os.execvp(talk[0], talk)
    at_terminal = os.isatty(0)
    before = termios.tcgetattr(0) if at_terminal else None

    def size(*_):
        fcntl.ioctl(screen, termios.TIOCSWINSZ, fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8))
    if at_terminal:
        tty.setraw(0)
        size()
        signal.signal(signal.SIGWINCH, size)
    why, sources, looked = "", [screen, 0], time.time()
    try:
        while not why:
            ready = select.select(sources, [], [], 1)[0]
            if screen in ready:
                try:
                    data = os.read(screen, 65536)
                except OSError:
                    data = b""
                if not data:
                    break
                try:
                    line.send([round(time.time() - start, 3), "o", data.decode(errors="replace")])
                except (OSError, No, http_error):
                    why = "the recording stopped"
                    break
                os.write(1, data)
            if 0 in ready:
                data = os.read(0, 65536)
                if data:
                    os.write(screen, data)
                else:
                    sources.remove(0)
            if time.time() - looked >= 1:
                why, looked = reason_to_close(me, number, line, start), time.time()
    finally:
        if before:
            termios.tcsetattr(0, termios.TCSADRAIN, before)
        try:
            os.kill(child, signal.SIGHUP)
            if why:
                time.sleep(0.2)
                os.kill(child, signal.SIGKILL)
        except ProcessLookupError:
            pass
    code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    return why or ("the system didn't let the broker in" if code == 255 else ""), code


def main():
    me = identity(folder)
    number = request_behind(me)
    if not number:
        sys.exit("no case is open for you")
    granted = ask(ACCESS + "session", {"request": number, "public_key": new_key(folder)}, pair=me)
    Path(folder, "key-cert.pub").write_text(granted["certificate"] + "\n")
    start, command = time.time(), [os.environ["SSH_ORIGINAL_COMMAND"]] if os.environ.get("SSH_ORIGINAL_COMMAND") else []
    name = f"{number:04d}-{granted['system']}-{granted['who']}-{time.strftime('%H%M%S', time.gmtime(start))}-{os.getpid()}"
    line = Line(me, name)
    line.send({"version": 2, "width": 120, "height": 40, "timestamp": int(start), "title": f"{granted['who']} on {granted['system']}", "request": number, "ticket": granted["ticket"],
               "approved_by": granted["approvals"], "command": " ".join(command)})
    if os.isatty(0):
        print(f"{granted['system']}, for {granted['who']}, until {stamp(granted['until'])}. This session is recorded.\r", file=sys.stderr, flush=True)
    why, code = between(me, number, granted, line, start, command)
    try:
        line.send([round(time.time() - start, 3), "x", why or "it was closed"])
    except (OSError, No, http_error):
        why = why or "the recording stopped"
    if why:
        print(f"\r\nthe session is closed: {why}\r", file=sys.stderr, flush=True)
        ask(ACCESS + "alert", {"alert": "a session was closed", "why": why, "who": granted["who"], "system": granted["system"], "request": number, "recording": name}, pair=me)
        code = 1
    return code


if __name__ == "__main__":
    import http.client
    http_error = http.client.HTTPException
    with tempfile.TemporaryDirectory(dir="/run/sessions") as folder:
        try:
            status = main()
        except (No, OSError, http_error) as error:
            print(f"refused: {getattr(error, 'why', error)}", file=sys.stderr)
            status = 1
    sys.exit(status)
