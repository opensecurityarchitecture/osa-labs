<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-071 Critical Role Separation

A gate in front of the key service from SP-057's lab. Nobody can change a rule by hand: an administrator asks, the system's owner approves, and a workflow with its own identity makes the change in stages, within a limit, and keeps the old values.

It builds [SP-071 Critical Role Separation](https://www.opensecurityarchitecture.org/patterns/sp-071/) with Gitea, OpenBao, SPIRE and nginx.

## Start

You need a VM that you can throw away, with Ubuntu 24.04 on x86-64, 4 GB of memory and 6 GB of free disk. The first download is about 450 MB.

```
./lab install SP-071
./lab up SP-071
./lab guide                # who is in the lab, the ways in with their addresses, and what to try
./lab test
./lab down
```

## Requires

`./lab up SP-071` starts SP-057 first, and `./lab test` runs the checks of both. `./lab test SP-071` runs this lab's alone.

| Lab | Interface | What it does there |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | `keys.lab.test:8200`, SPIFFE identities for `critical-actions`, `oversight` | The gate stands in front of SP-057's OpenBao: its rules, roles and leases change through one approved workflow. SPIRE issues the identities of that workflow and of the oversight zone |

## People

The people are made up. Sign in as one of them to see the lab with their rights.

| Person | Role | Sign in | What they can do |
| --- | --- | --- | --- |
| Mei, critical account | Critical Administrator | `./lab as mei-critical` | Ask for a change to the key service's rules, sign-ins and accounts, and lock an account. The account works on the critical workstation only |
| Ines, critical account | Critical System Owner | `./lab as ines-critical` | See what a request changes, and approve it. Ines can't write a request or add to one |
| Mei | Platform Engineer | `./lab as mei` | Mei's everyday account: read every rule, and change none |
| Omar | Security Operations | `./lab as omar` | Stop all critical actions at the key service itself, and go on cutting off compromised services |
| Nia | Key Custodian | `./lab as nia` | With Sol, put the gate in place and lift a freeze |
| Sol | Key Custodian | `./lab as sol` | With Nia, the same |

## Ways in

`./lab guide` prints each address and the command that opens it. All of them answer on the VM only.

| Way in | Address | What it is |
| --- | --- | --- |
| The critical workstation | `https://critical.lab.test:8443` | The command `critical` asks for a change, shows it, approves it and undoes it |
| The records | `~/.osa-labs/evidence/sp-071/oversight/records.jsonl` | What the workflow was about to do, for whom, who approved it, and how it ended |
| Calls to the duty analyst | `~/.osa-labs/evidence/sp-071/oversight/alerts.jsonl` | Refused attempts, new paths to a critical right, and rights used outside the workflow |
| Paths to a critical right | `~/.osa-labs/evidence/sp-071/oversight/paths.json` | Who holds such a right, by which path, and whether the register lists it. Written every five seconds |
| The door's log | `~/.osa-labs/evidence/sp-071/door/door.jsonl` | Each call to the workflow, with the certificate that made it |

## Try these first

| Run | Expect |
| --- | --- |
| `./lab as mei bao policy delete records` | A refusal, although Mei runs the key service |
| `./lab as mei-critical critical request "Accounts for the night shift" accounts/night-01.json='{"groups": [], "locked": false}'` | A number, and the request waits |
| `./lab as ines-critical critical list` | The request, with the person who asked |
| `./lab as mei-critical critical approve last` | A refusal |
| `./lab as ines-critical critical approve last; sleep 5` | The list of what it changes. The workflow makes the change within seconds |
| `./lab as mei bao read identity/entity/name/night-01` | The new account, in the key service |
| `./lab as mei-critical critical undo last; sleep 5` | The account is gone again. An exact undo needs no second person, so a mistake is quickly put right |
| `tail -20 ${LAB_HOME:-~/.osa-labs}/evidence/sp-071/oversight/alerts.jsonl` | Mei's attempt by hand, with the name, the time and the rule |

## The network

The lab uses the zones of [the lab network](../../README.md#the-lab-network). These connections are open, and the firewall closes every other one. `./lab network` counts how often each was used.

| From | To | Port | Why |
| --- | --- | --- | --- |
| Administration | `critical.lab.test` | 8443 | The critical administrator asks for a change, and the system's owner approves it |
| `critical-workflow.lab.test` | `oversight.lab.test` | 8443 | The workflow writes down what it is about to do before it does it |
| `oversight.lab.test` | `keys.lab.test` | 8200 | The oversight zone reads who holds which right |
| `oversight.lab.test` | `critical.lab.test` | 8443 | The oversight zone reads the register of critical roles |
| Users | Nothing |  | Everyday computers. They reach neither the key service nor the workflow |

## What is tested

The last run was on 2026-12-28: 36 of 36 checks passed.

| Step of the pattern | Tested | Still to test |
| --- | --- | --- |
| List the critical roles | in full |  |
| Map attack paths to the roles | in full |  |
| Create separate identities | in part | An organisation's directory with passwords, and two hardware keys for each critical account |
| Replace lost keys in person | not tested | An exercise: somebody calls the service desk as an administrator who lost a key |
| Separate conflicting duties | in full |  |
| Refuse everyday accounts | in part | Everyday accounts can still sign in to the key service to read its rules |
| Supply the plane from inside | not tested | A device management service, and critical workstations that are computers of their own |
| Request a critical action | in full |  |
| Approve the critical action | in full |  |
| Run the action within limits | in full |  |
| Undo a wrong change | in full |  |
| Record outside the plane | in full |  |
| Detect a new path or holder | in part | The call itself, to a person at night |
| Freeze all critical actions | in full |  |
| Test from an ordinary account | in part | A person who tries it with nobody on duty told |
| Rebuild the plane | in part | Clean computers, and a signed copy that nobody can change |

## Good to know

- To freeze every critical action, Omar takes away the workflow's own sign-in: `AREA= ./lab as omar bao delete auth/workflow/certs/critical-actions`, then `AREA= ./lab as omar bao lease revoke -prefix auth/workflow/login`. It works while the workflow and Gitea are down. `./lab up SP-071` lifts the freeze, with both custodians.
- Some changes run without a second person, because waiting would do harm: five account locks an hour, and an exact return to the state before the last change. The next lock waits for an approval.
- Ines can approve and can't write. With both rights, one person could add a line to somebody else's request and approve it.
- Whoever has root on the VM can do anything in this lab, such as read the custodians' parts of the key. In production the plane runs on machines of its own, and each critical account has a hardware key.
- The workflow could be taken over too. The key service holds it in: its own rule, its sign-in and the people who stop and watch it sit one level above the area it can change.
