"""Runs the program that the package brought. It reads it once, at the start, so an update counts only after a restart. The agent beside it starts it."""

import json
from pathlib import Path

from common import No, note, serve

program, settings = {}, Path("/state/settings.json")
exec(compile(Path("/state/root/usr/share/lab/greeting.py").read_text(), "greeting.py", "exec"), program)


def answer(call):
    if (call.method, call.path) == ("GET", "/version"):
        return {"program": "lab-greeting", "version": program["VERSION"]}
    if (call.method, call.path) == ("GET", "/health"):
        return {"well": program["health"]()}
    if (call.method, call.path) == ("GET", "/hello"):
        code, said = program["answer"](call.query.get("name", "stranger"))
        note("/state/requests.jsonl", caller=call.program or call.person, name=call.query.get("name"), answered=code)
        return code, said, {}
    if (call.method, call.path) == ("POST", "/login"):
        factory = json.loads(settings.read_text())["password"] == "factory" if settings.exists() else False
        if factory and call.body.get("password") == "factory":
            return {"welcome": "admin"}
        raise No(401, "wrong password")
    raise No(404, "there is nothing here")


serve(answer)
