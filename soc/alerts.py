"""
Reads the alerts of the virtual SOC, as Omar does.

    ./lab alerts                               those of the last 15 minutes
    ./lab alerts --since 60                    those of the last 60 minutes
    ./lab alerts --wait "some words" --for 300 waits up to 300 seconds for an alert with those words in its title, and fails without one
"""
import shlex, sys, time

from load import call


def alerts(since):
    got = call("POST", "wazuh-findings-v5-*/_search?ignore_unavailable=true", {"size": 1000, "sort": [{"@timestamp": "asc"}], "query": {"range": {"@timestamp": {"gte": since}}}})
    return [hit["_source"] for hit in got["hits"]["hits"]]


def main(*given):
    options = dict(zip(given[::2], given[1::2]))
    if len(given) % 2 or set(options) - {"--since", "--wait", "--for"}:
        sys.exit(__doc__.strip())
    if "--wait" in options:
        since, begun = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time()
        while time.time() - begun < int(options.get("--for", 300)):
            for one in alerts(since):
                if options["--wait"].lower() in one["wazuh"]["rule"]["title"].lower():
                    return print(f"{one['@timestamp']}  {one['wazuh']['rule']['title']}")
            time.sleep(2)
        sys.exit(f"no alert with those words in {options.get('--for', 300)} seconds")
    for one in alerts(f"now-{int(options.get('--since', 15))}m"):
        print(f"{one['@timestamp']}  {one['wazuh']['rule'].get('level', '')}  {one['wazuh']['rule']['title']}")


# An invited player's words arrive as one line, and go nowhere but here
main(*(shlex.split(sys.argv[2])[1:] if sys.argv[1:2] == ["--line"] else sys.argv[1:]))
