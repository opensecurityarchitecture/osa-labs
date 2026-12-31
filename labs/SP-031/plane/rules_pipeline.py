"""The only way into the detection engine. A rule comes from the main branch of security/detections, and goes live when it fires on its recorded attack.

It tries the rules of each pull request too, and says there what came of it.
"""

import io
import json
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, program_call, stamp

sys.path.insert(0, "/soc")
import load  # noqa: E402

REPO, REGISTER, STATE, KNOWN = "https://code.osa.test:8443/api/v1/repos/security/detections", Path("/evidence/register.json"), Path("/state/live.json"), Path("/state/known.json")


def folder_of(commit, into):
    with tarfile.open(fileobj=io.BytesIO(program_call(f"{REPO}/archive/{commit}.tar.gz", raw=True))) as files:
        files.extractall(into, filter="data")
    return next(Path(into).iterdir())


def unfit(folder):
    """What can be seen without the engine. Every rule reads fields that we have, comes with a recorded attack, and has its row in the register: the technique, the source, the owner."""
    rows, wrong = json.loads((folder / "register.json").read_text()), {}
    for path in folder.glob("*/rule.yml"):
        name = path.parent.name
        try:
            load.sigma(load.read(path))
        except (load.yaml.YAMLError, KeyError, TypeError, AttributeError) as error:
            wrong[name] = f"can't be read: {type(error).__name__} {str(error)[:80]}"
        if not (path.parent / "recorded.jsonl").exists():
            wrong[name] = "has no recorded attack"
        if not all(rows.get(name, {}).get(k) for k in ("owner", "source", "technique")):
            wrong[name] = "has no owner, source or technique in register.json"
    return wrong


def try_out(commit, publish):
    """Returns what went wrong, by rule. The engine keeps the old rules until every new one has passed."""
    with tempfile.TemporaryDirectory() as into:
        folder = folder_of(commit, into)
        if wrong := unfit(folder):
            return wrong
        try:
            known = json.loads(KNOWN.read_text()) if KNOWN.exists() else None
            if known:
                wrong, known = load.change(str(folder), known, publish)
            else:
                known = load.draft(str(folder))
                wrong = load.tried(str(folder), known["integrations"])
                if wrong and all(str(wrong.get(path.parent.name, "")).startswith("stays silent") for path in folder.glob("*/rule.yml")):
                    raise SystemExit("every rule stays silent, so the engine isn't listening yet")
                if not wrong and publish:
                    load.live(known["rules"])
            if not wrong and publish:
                keep(KNOWN, known)
                until_seen()
                keep(REGISTER, {name: {**row, "tested": stamp(), "commit": commit[:10]} for name, row in json.loads((folder / "register.json").read_text()).items()})
        except SystemExit as said:   # whatever state that left behind, the next round begins with everything new
            KNOWN.unlink(missing_ok=True)
            return {"the engine": str(said)[:200]}
        return wrong


def until_seen():
    """New detectors take about a minute to look. The rules are live when a test event has come out as a finding."""
    since = stamp()
    for _ in range(150):
        got = load.call("POST", "wazuh-findings-v5-*/_search?ignore_unavailable=true", {"size": 0, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": since}}}, {"match_phrase": {"wazuh.rule.title": "Test event"}}]}}})
        if got["hits"]["total"]["value"]:
            return
        time.sleep(2)
    raise SystemExit("the rules are loaded, and no test event came out in five minutes")


def say(commit, wrong):
    text = "; ".join(f"{name} {why}" for name, why in wrong.items()) or "every rule fires on its recorded attack and is silent on the ordinary events"
    program_call(f"{REPO}/statuses/{commit}", "POST", {"context": "rules-pipeline", "state": "failure" if wrong else "success", "description": text[:200]})
    return text


keep_fresh()
done = json.loads(STATE.read_text()) if STATE.exists() else {"live": None, "tried": []}
print("rules-pipeline is ready" if done["live"] else "rules-pipeline runs", flush=True)
while True:
    try:
        for pull in [] if not done["live"] else program_call(f"{REPO}/pulls?state=open"):
            if (commit := pull["head"]["sha"]) not in done["tried"]:
                wrong = try_out(commit, publish=False)
                if "the engine" in wrong:   # it has lost its rules, and that isn't the author's fault. First everything on main again, then this one
                    print("the engine:", wrong["the engine"], flush=True)
                    done["live"] = None
                    break
                note("/evidence/rules.jsonl", commit=commit[:10], pull=pull["number"], by=pull["user"]["login"], live=False, answer=say(commit, wrong))
                done["tried"] = [*done["tried"], commit][-100:]
        if (commit := program_call(f"{REPO}/branches/main")["commit"]["id"]) != done["live"]:
            wrong = try_out(commit, publish=True)
            note("/evidence/rules.jsonl", commit=commit[:10], live=not wrong, answer=say(commit, wrong))
            done["live"] = commit if "the engine" not in wrong else None   # a rule that fails waits for its author. The engine gets another try
            print("rules-pipeline is ready" if not wrong else f"not live: {wrong}", flush=True)
        keep(STATE, done)
    except (OSError, No, KeyError, ValueError) as error:
        print("error:", type(error).__name__, str(error)[:200], flush=True)
    time.sleep(4)
