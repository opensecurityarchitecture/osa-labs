# Scenarios

A scenario is something that goes wrong in one lab, and the response to it. It starts with an attack, or with an event: a fault, a mistake or a misuse. Each side is a playbook in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the OASIS standard for security playbooks: steps with a command, a desk, and what comes next when the command works and when it fails. So the end that a playbook reaches is the result of the round.

Each lab's README has its own scenarios, with the steps and the last results.

## Play one

```
./lab up SP-059 --with soc
./lab play                                 # the scenarios of the labs that are up
./lab play stolen-key                      # both sides at once
./lab play stolen-key attack               # the attack runs, and you defend
./lab play stolen-key defence --by-hand    # that side's steps, for a person or an AI agent to take

./lab up SP-010
./lab play leaver                          # a fault and the response, with the time to the alert, to containment and to normal work
./lab play leaver event                    # the fault happens, and you respond
./lab play leaver --without-response       # the fault alone. The proof has to fail then, or it would show nothing
./lab play leaver --with everyday          # everybody else does their usual work meanwhile, and you see what the response breaks

./lab up SP-029
./lab play many-records --story agreed     # the same act with another reason behind it, which the records hold

./lab up SP-028
./lab play emergency-by-hand --response setting-by-hand   # an event with the playbook for another one, which has to notice and ask for help
```

**Every response first checks whether it fits.** Two events can raise the same alert. So one step, before anything is contained, looks for a fact that tells this event from others like it. If the fact is missing, the playbook ends with a request for help: what else it could be, and whom to ask. Knowing when to ask is a skill, for a person and for an AI agent.

## Several people in one lab

```
./lab invite omar "ssh-ed25519 AAAA... sam"   # Sam's public key opens Omar's desk
./lab invite                                  # who is invited, and to which desk
./lab invite --end sam                        # ends the invitation and closes what Sam has open
```

Sam then runs `ssh osa@your-vm`, or one command: `ssh osa@your-vm kubectl get pods`. At Kit's desk, `kali` and `breach` lead to the workstation and to the breached service. At Omar's, `alerts` reads the virtual SOC.

- The key opens that one desk, which is a container with 512 MB of memory, one CPU and 256 processes. SSH refuses tunnels, agents and other commands for it.
- `evidence/players.jsonl` has every sign-in, with the player's name and the first command.
- `./lab invite --end all` ends every invitation and closes every open desk, including those that a scenario is using. `./lab down` does the same.
- One lab holds one set of evidence. Give each team a VM of its own.

## The files of a scenario

| | |
| --- | --- |
| `scenarios/<name>/attack.json` or `event.json`, and `defence.json` | The two playbooks. Each step names its ATT&CK technique, the Sigma rule that should find it, or the pattern's step that it tries. An event names the pattern's threats |
| `scenarios/<name>/event.sh` | What no person does at a desk, such as a feed that publishes an advisory. The steps of the lab itself run this script or `./lab cut`, and nothing else |
| `scenarios/<name>/attack-flow.json` | The attack in [Attack Flow](https://center-for-threat-informed-defense.github.io/attack-flow/), which `./lab readme` makes from `attack.json` |
| `scenarios/<name>/stories.json` | The back stories of an event, where it has some. Each says what happened and which end of the response is right |
| `casting/<name>.json` | A script for the other people on stage. It names acts, and the `guide.json` of each lab says what an act is for each person there |
| `scenarios/<name>/stage.sh` | Sets the lab up for a round, and leaves it whole afterwards |
| `~/.osa-labs/evidence/plays.jsonl` | Every step of every round, with its time and its exit code. What each command printed is in `plays/` beside it |

We play each scenario twice by its script, with the response and without it. With it, every proof has to hold. Without it, at least one has to fail. `python3 base/plays.py` writes the results of your own machine's last rounds into each lab's `plays.json`, and `./lab readme` puts them into the lab's README.

A step goes the same way as the words of an invited player, with the same limits.

Write `__round_begins__:value` in a command to get the time at which the round began. Use it in each wait for an alert and in each proof that reads a record, so that they count this round alone.

`./lab play stolen-key defence --soarca <address>` prints the playbook for [SOARCA](https://github.com/COSSAS/SOARCA), an open-source runner. It signs in over SSH at each desk, with a key that you invite: put the private keys in SOARCA's key folder as `omar`, `mei` and `lea`. SOARCA 1.2.0 ends a run at the first step that fails, so give it the defence, and let `./lab play stolen-key attack` play the other side. We ran it that way on 28 December 2026, and all eight steps passed.
