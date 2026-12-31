<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-071 Critical Role Separation

A gate in front of the key service from SP-057's lab. Nobody can change a rule by hand: an administrator asks, the system's owner approves, and a workflow with its own identity makes the change in stages, within a limit, and keeps the old values.

It builds [SP-071 Critical Role Separation](https://www.opensecurityarchitecture.org/patterns/sp-071/) with Gitea, OpenBao, SPIRE and nginx.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 6 GB of free disk. The first run downloads about 450 MB. In our last run the VM used 1.2 GB at rest and at most 1.3 GB during the checks. Beside labs that are already up, this one adds 0.2 GB.

```
./lab install SP-071
./lab up SP-071
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-071` starts SP-057 first. `./lab test` runs the checks of both labs, and `./lab test SP-071` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `critical-actions`, `oversight` | The gate stands in front of SP-057's OpenBao: its rules, roles and leases change through one approved workflow. SPIRE issues the identities of that workflow and of the oversight zone |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Mei Decker, critical account | Critical Administrator | `./lab as mei-critical` | Request a change to the key service's rules, sign-ins and accounts, and lock an account. The account works on the critical workstation only |
| Ines Steward, critical account | Critical System Owner | `./lab as ines-critical` | Read what a request changes, and approve it. Ines can't write a request or add to one |
| Mei Decker | Platform Engineer | `./lab as mei` | Mei's everyday account: read every rule, and change none |
| Omar Vigil | Security Operations | `./lab as omar` | Stop all critical actions at the key service itself, and go on cutting off compromised services |
| Nia Locke | Key Custodian | `./lab as nia` | Put the gate in place and lift a freeze, together with Sol |
| Sol Keyes | Key Custodian | `./lab as sol` | Put the gate in place and lift a freeze, together with Nia |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The critical workstation | `https://critical.osa.test:8443` | The command `critical` asks for a change, shows it, approves it and undoes it |
| Action records | `~/.osa-labs/evidence/sp-071/oversight/records.jsonl` | What the workflow was about to do, for whom, who approved it, and how it ended |
| Alerts to the duty analyst | `~/.osa-labs/evidence/sp-071/oversight/alerts.jsonl` | Refused attempts, new paths to a critical right, and rights used outside the workflow |
| Paths to a critical right | `~/.osa-labs/evidence/sp-071/oversight/paths.json` | Who holds such a right, by which path, and whether the register lists it. Written every five seconds |
| Workflow access log | `~/.osa-labs/evidence/sp-071/door/door.jsonl` | Each call to the workflow, with the certificate that made it |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as mei bao policy delete records` | A refusal, although Mei runs the key service |
| `./lab as mei-critical critical request "Accounts for the night shift" accounts/night-01.json='{"groups": [], "locked": false}'` | A number, and the request waits |
| `./lab as ines-critical critical list` | The request, with the person who asked |
| `./lab as mei-critical critical approve last` | A refusal |
| `./lab as ines-critical critical approve last; sleep 5` | The list of what it changes. The workflow makes the change within seconds |
| `./lab as mei bao read identity/entity/name/night-01` | The new account, in the key service |
| `./lab as mei-critical critical undo last; sleep 5` | The account is gone again. An exact undo needs no second person, so a mistake is quickly put right |
| `tail -20 ${LAB_HOME:-~/.osa-labs}/evidence/sp-071/oversight/alerts.jsonl` | Mei's attempt by hand, with the name, the time and the rule |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Administration | `critical.osa.test` | 8443 | The critical administrator asks for a change, and the system's owner approves it |
| `critical-workflow.osa.test` | `oversight.osa.test` | 8443 | The workflow writes down what it is about to do before it does it |
| `oversight.osa.test` | `keys.osa.test` | 8200 | The oversight zone reads who holds which right |
| `oversight.osa.test` | `critical.osa.test` | 8443 | The oversight zone reads the register of critical roles |
| Users | Nothing |  | Everyday computers. They reach neither the key service nor the workflow |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.40.30` | `critical.osa.test` | Gitea, where a critical action is asked for and approved |
| `10.77.40.31` | `critical-workflow.osa.test` | The program that carries out an approved critical action, and writes it down first |
| `10.77.60.20` | `oversight.osa.test` | The program that compares rights with what was approved |

## Scenario: path-by-mistake

Pia is new and should read the reports. Mei asks for the account and Ines approves it. Neither sees that the group for reports lies inside another one, whose members may write rules. The oversight zone finds the new path and tells Omar, step by step. Mei takes the request back, which needs no second person. The path is gone, and the work of the others goes on.

It plays these threats of the pattern: A routine change opens a new path. Approvers agree without reading. The event is a mistake.

`./lab play path-by-mistake` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play path-by-mistake event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play path-by-mistake --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 8 s, contained 13 s, normal work 15 s) | 1 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/path-by-mistake/event.json) and [`defence.json`](scenarios/path-by-mistake/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Ask for an account for Pia | `mei-critical` | It looks like any other request | Request a critical action |  |
| Approve it | `ines-critical` | One small file, so Ines agrees. Seconds later the account is there | Approve the critical action | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | The oversight zone reads the rules every few seconds here. It names the holder and each step of the path | Detect a new path or holder | Time to the alert |
| Read the path | `omar` | Pia's account is in one group, that group lies in another, and the second one may write rules | Map attack paths to the roles | Does this playbook fit? |
| Undo the request | `mei-critical` | An exact undo needs no approval, so a mistake is quickly put right | Undo a wrong change |  |
| Wait until the path is gone | `omar` | The next reading doesn't have it | Map attack paths to the roles | Time to containment |
| Look for Pia's account | `mei` | It's gone from the key service | Undo a wrong change | Proof |
| Read a rule, as every day | `mei` | The everyday accounts work as before | Refuse everyday accounts | Time to normal work |
| Hold the people against the register | `omar` | Every account with a critical right is on it. Two groups still aren't, and they are the way that Pia came in | List the critical roles | Proof |

Possible outcomes of the response:

- No alert came. Look at the oversight zone: has it read the rules in the last minute?
- Ask for help: this playbook doesn't fit. The path isn't the one that this playbook undoes. Another change may have opened it. Ask Noor to read it with you
- Call the owner of the key service. A step failed. Omar can freeze every critical action, and people decide what comes next
- Nobody has a right by mistake. Take the group for reports out of the other one, and then give Pia the account

## Test coverage

The last run was on 2026-12-30: 36 of 36 checks passed. Of the pattern's 16 steps, 9 are tested in full and 5 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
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

## Notes

- To freeze every critical action, Omar takes away the workflow's own sign-in: `AREA= ./lab as omar bao delete auth/workflow/certs/critical-actions`, then `AREA= ./lab as omar bao lease revoke -prefix auth/workflow/login`. It works while the workflow and Gitea are down. `./lab up SP-071` lifts the freeze, with both custodians.
- Some changes run without a second person, because waiting would do harm: five account locks an hour, and an exact return to the state before the last change. The next lock waits for an approval.
- Ines can approve and can't write. With both rights, one person could add a line to somebody else's request and approve it.
- Whoever has root on the VM can do anything in this lab, such as read the custodians' parts of the key. In production the plane runs on machines of its own, and each critical account has a hardware key.
- The workflow could be taken over too. The key service holds it in: its own rule, its sign-in and the people who stop and watch it sit one level above the area it can change.
