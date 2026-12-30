"""Tries a lab's detections.

python3 check.py <folder> [name]          runs each attack and times how long the finding takes
python3 check.py <folder> --quiet 600     an ordinary day of 600 seconds, which should give no findings
python3 check.py listening                waits until the SOC reads the lab's records, which takes a minute or two after a start
"""
import collections, glob, json, os, subprocess, sys, time

from load import call, read

LIMIT = 300  # a finding within five minutes


def found(title, since):
    got = call("POST", "wazuh-findings-v5-*/_search?ignore_unavailable=true", {"size": 0, "query": {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": since}}}, {"match_phrase": {"wazuh.rule.title": title}}]}}})
    return got["hits"]["total"]["value"]


def listening():
    """New rules take a minute or two to start. An attack before that goes unseen, so wait for the first fresh record."""
    start = time.time()
    while time.time() - start < LIMIT:
        got = call("POST", "wazuh-events-v5-*/_search?ignore_unavailable=true", {"size": 0, "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": "now-60s"}}}, {"match_phrase": {"wazuh.space.name": "custom"}}]}}})
        if got["hits"]["total"]["value"]:
            return
        if time.time() - start < 2:
            print("waiting for the SOC to read the lab's records", flush=True)
        time.sleep(2)
    sys.exit(f"The SOC has read none of the lab's records in {LIMIT} s. ./lab soc loads its rules again.")


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def quiet(folder, seconds):
    listening(); since = now()
    subprocess.run(["bash", f"{folder}/normal.sh", seconds])
    time.sleep(90)  # the last records need a batch and a run of the detectors
    got = call("POST", "wazuh-findings-v5-*/_search?ignore_unavailable=true", {"size": 10000, "_source": ["wazuh.rule.title"], "query": {"range": {"@timestamp": {"gte": since}}}})
    seen = collections.Counter(hit["_source"]["wazuh"]["rule"]["title"] for hit in got["hits"]["hits"])
    rules = [read(path) for path in glob.glob(f"{folder}/*/rule.yml")]
    for title in [r["title"] for r in rules if r["level"] == "informational"]:   # a test of the platform itself, which has to be there
        print(f"{seen.pop(title, 0)} findings in {seconds} ordinary seconds  {title}, as it should")
    ours = {r["title"] for r in rules if r["level"] != "informational"}
    for title in sorted(ours | set(seen)):
        print(f"{seen[title]} findings in {seconds} ordinary seconds  {title}")
    sys.exit(bool(seen))


def main(folder, only=""):
    listening(); waiting, since = {}, now()
    for path in sorted(glob.glob(f"{folder}/*{only}*/attack.sh")):
        title = read(os.path.join(os.path.dirname(path), "rule.yml"))["title"]
        subprocess.run(["bash", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        waiting[title] = time.time()
    while waiting and time.time() - min(waiting.values()) < LIMIT:
        for title in [t for t in waiting if found(t, since)]:
            print(f"found after {time.time() - waiting.pop(title):3.0f} s  {title}", flush=True)
        time.sleep(2)
    for title in waiting:
        print(f"not found in {LIMIT} s  {title}")
    sys.exit(bool(waiting))


if __name__ == "__main__":
    if sys.argv[1:] == ["listening"]:
        sys.exit(listening())
    if sys.argv[2:3] == ["--quiet"]:
        quiet(sys.argv[1], sys.argv[3])
    main(*sys.argv[1:])
