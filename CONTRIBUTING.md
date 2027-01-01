# Contributing to the OSA labs

Thank you for helping. New detections, checks, events and playbooks are all welcome, and so are reports of what went wrong on your machine.

Please open an issue first for anything large. In a pull request, say how you tested your change. A new detection comes with its rule and a harmless attack that sets it off. A new check says what to try and the result to expect. Each event is a fixed script that stays inside the lab network and works on made-up data. Each response has one step, before it contains anything, that says whether the playbook fits. When it doesn't, the playbook asks a person for help.

## How the tests work

A result is published after two runs, each from nothing: build, test, destroy, build again from the code, test again. Every check has to pass in both.

- A check carries the name of the pattern's step that it tries.
- A check that expects a refusal should have a control: the same request from a caller who may make it. If the control fails, so does the check. `results.json` records it as `control`. In some older checks another check of the same step shows the allowed request, and a few still need one.
- A refusal counts when the far end or the firewall gave it. A tool that didn't start is a failure.
- A step that the lab can show only in part says in `results.json` what waits.

## What each file holds

| Path | Holds |
| --- | --- |
| `lab` | The command, in bash and Python 3 as Ubuntu ships them |
| `base/` | The network, the desks, the cluster, and the pinned downloads: `images.txt` by digest, `downloads.txt` by SHA-256 |
| `services/` | What several labs share: the key service (OpenBao) and the identity service (SPIRE) |
| `parts/` | What our own programs share: the server and the calls between programs (`common.py`), the client for the store (`s3.py`), and the build of an image. A lab's build puts them beside its programs in `plane/` |
| `soc/` | The virtual SOC, which plugs into a lab |
| `labs/SP-NNN/` | One lab: `up.sh`, `compose.yaml` or the cluster's manifests, its programs, and `tests.py` |
| `labs/SP-NNN/uses.txt` | The labs that it requires, one a line, with what it takes from each |
| `labs/SP-NNN/connections.json` | The connections that it opens, each with a reason |
| `labs/SP-NNN/workloads.json` | The programs that get an identity, each with an owner and a purpose |
| `labs/SP-NNN/with/SP-MMM/` | What the two add to each other, and the checks for it |
| `labs/SP-NNN/scenarios/` | An attack or an event, and the response, as playbooks |
| `labs/SP-NNN/about.json`, `guide.json` | What it builds and requires, and its personas, entry points and exercises |
| `labs/SP-NNN/results.json` | The last run: date, versions and every check |
| `together.json` | Runs in which several labs passed all their checks side by side |
| `memory.json` | What each lab has in memory, alone and beside the others. `base/alone.sh` and `python3 base/guide.py memory` measure it on a VM |
| `COMPANY.md` | What the company does, what has to keep running and who decides. Everybody reads it first |
| `RULES.md` | How people there decide: when to act, whom to ask and who may change what |
| `people.json` | The personas that all labs share, and what each of them knows |
| `parts.json` | The products, with what each does in the labs. For each kind of part in the patterns: the real software that a lab runs for it, a stand-in, or an exercise for people. `python3 coverage.py <path to osa-data>` counts how much of each pattern that covers |

`./lab readme` writes each lab's README, and the tables in the main one and in `base/README.md`, from these files. A check on GitHub fails when one is out of step.

## The terms

These apply to everything you send to this repository from 30 December 2026.

"OSA" here means the founders of Open Security Architecture, named on the [core team page](https://www.opensecurityarchitecture.org/about/core-team/), and any company or foundation they set up to run it.

**Your work stays yours.** You keep the copyright in what you contribute, and you may use it anywhere else as you like.

**What you allow OSA.** You give OSA a permanent, worldwide, free licence to use, change, publish and license your contribution, under the [licences of this repository](README.md#licence) and under other terms as well. We need the second part so that a company can buy OSA for a product that it doesn't share.

**What OSA promises.** Whatever we publish from your contribution stays available to everybody under an open licence too. We credit you by the name that you choose.

**What you confirm.** The work is your own, or you have the right to give it, also towards your employer. You tell us about each part that comes from somewhere else, with its licence.

**How you agree.** Add this line to each commit, with your own name and email address:

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` writes it for you. The address is public, and GitHub's private address for your account works too.

To add the line to commits you have already made, run this on your branch, where `upstream` is this repository:

```
git fetch upstream
git rebase --signoff upstream/main
git push --force-with-lease
```

A check looks for the line in each pull request from a fork. If you only correct a typo or a link, leave the line out: one of the team will merge your change as it is.
