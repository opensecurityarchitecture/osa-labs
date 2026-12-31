<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-028 Secure DevOps Pipeline

A pipeline around SP-058's code server: a gate on each change, roles for jobs in place of stored keys, a small production that checks what it is given, a comparison with the code every two minutes, and an archive that the pipeline can't reach.

It builds [SP-028 Secure DevOps Pipeline](https://www.opensecurityarchitecture.org/patterns/sp-028/) with Gitea, OpenBao, SPIRE, cosign and nginx.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 6 GB of free disk. The first run downloads about 550 MB. In our last run the VM used 1.4 GB at rest and at most 1.8 GB during the checks. Beside labs that are already up, this one adds 0.1 GB.

```
./lab install SP-028
./lab up SP-028
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-028` starts SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-028` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | `keys.osa.test:8200`, SPIFFE identities for `gate`, `tokens`, `production`, `archive` | OpenBao's transit engine signs the statement that each job gets from the token service. SPIRE issues the identities of the lab's services |
| [SP-058 Software Supply Chain](../SP-058/) | `code.osa.test:8444`, image `osa-supply:lab` | Its Gitea holds the code of the pipeline and runs the jobs. Its signer signs the releases, and its package registry holds them |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Ana Cody | Developer | `./lab as ana` | Propose a change to the shop's program or to production, and read the gate's findings |
| Ravi Fyles | Developer | `./lab as ravi` | Propose the same changes as Ana, and review Ana's |
| Mei Decker | Platform Engineer | `./lab as mei` | Approve changes to workflow files, and change a setting by hand at production's console |
| Noor Finch | Security Architect | `./lab as noor` | Change the list of approved actions, with Omar's review |
| Ines Steward | Service Owner | `./lab as ines` | Approve a major release, which is a change to production's settings |
| Omar Vigil | Security Operations | `./lab as omar` | Read the archive's alerts, stop the whole pipeline, and block a release in production |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `https://code.osa.test:8443` | The command `pipeline` proposes and reviews changes, and shows runs, alerts and production |
| Production's console | `https://production.osa.test:8443` | The settings, the release that runs and the ones that are blocked |
| Gate decisions | `~/.osa-labs/evidence/sp-028/gate/gate.jsonl` | Each change it looked at, the answer and the reason |
| Job identity log | `~/.osa-labs/evidence/sp-028/tokens/tokens.jsonl` | Which job asked for a statement, and whether it got one |
| Production audit log | `~/.osa-labs/evidence/sp-028/production/production.jsonl` | Each sign-in, change and refusal, with the job or the person behind it |
| The archive | `~/.osa-labs/evidence/sp-028/archive/` | A copy of every run with its log, the events at the code server's door, and the alerts |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as ana pipeline propose 'Use a handy action' .gitea/workflows/handy.yml=@/dev/stdin < labs/SP-028/seed/by-tag.yml && sleep 5 && ./lab as ana pipeline changes` | The gate refuses it. A tag can be moved to other code, and a commit can't |
| `./lab as ana pipeline propose '[routine] weekly backups' 'settings.json=@/dev/stdin' < labs/SP-028/seed/weekly.json && ./lab as ravi pipeline review last` | Ravi's approval isn't enough. The settings are the service owner's |
| `./lab as ines pipeline review last && ./lab as ana pipeline merge last` | Ines approves and Ana lets it in. A job then takes it to production with a role that lasts five minutes |
| `sleep 25; ./lab as mei pipeline production` | Production has the new setting, and nobody typed a key |
| `./lab as mei pipeline set backups=none` | The console allows it, as every cloud does |
| `for i in $(seq 180); do ./lab as omar pipeline alerts \| grep backups && break; sleep 1; done` | Within about two minutes an alert says what differs, and Omar has the case |
| `./lab as omar pipeline stop 'an exercise'` | No workflow starts, no job gets a statement, and production ends every session |
| `./lab as omar pipeline start` | Statements signed with the old key are worth nothing |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Cosign](https://github.com/sigstore/cosign) | Signs releases and checks the signatures | Apache-2.0 |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Build machines | `tokens.osa.test` | 8443 | A job swaps its own token for a statement of which job it is |
| Build machines | `production.osa.test` | 8443 | A job signs in to production with that statement |
| Users | `production.osa.test` | 8443 | The platform engineer uses production's console |
| Security | `production.osa.test` | 8443 | Security operations end every session and block a suspect release |
| Security | `tokens.osa.test` | 8443 | Security operations close the token service, and open it with a new key |
| `production.osa.test` | `tokens.osa.test` | 8443 | Production asks for the key that statements are signed with |
| `production.osa.test` | `code.osa.test` | 8443 | Production fetches a release with its signature and its approval |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.40.70` | `tokens.osa.test` | The token service: a build job's statement for a credential that lasts minutes |
| `10.77.20.60` | `production.osa.test` | Production, which runs what the pipeline deployed |

## Scenario: emergency-by-hand

An address tries one password after another at the shop. Omar asks Mei to turn it away at once, so Mei does it by hand at production's console. The alert is the same as for a change that nobody wanted. This one was right, so Omar keeps it. Ana writes it into the code and Ines approves, and production never lets the address in.

It plays a threat of the pattern: Production is changed outside the pipeline. The event is a mistake.

`./lab play emergency-by-hand` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play emergency-by-hand event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play emergency-by-hand --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 38 s, normal work 98 s) | 1 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/emergency-by-hand/event.json) and [`defence.json`](scenarios/emergency-by-hand/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Turn an address away by hand | `mei` | It can't wait for a review. Mei gives the reason, and production keeps it |  | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | The comparison runs every two minutes here. A real one runs at least daily | Detect drift from the code | Time to the alert |
| Read who set it and why | `omar` | The alert has the name, the time and the reason. Running the approved code again would undo it | Investigate unusual activity | Does this playbook fit? |
| Write the change into the code | `ana` | The code says what production has, and the reason stands in the change | Submit the change for review |  |
| Approve the change | `ines` | Production's settings change, so this is for the service owner | Submit the change for review |  |
| Let the change in | `ana` | The service owner approves and doesn't write code, so Ana does this part | Submit the change for review |  |
| Wait for a clean comparison | `ana` | The next one finds no difference | Detect drift from the code | Time to normal work |
| See that the address is still turned away | `omar` | Production has the setting, and now it comes from the code | Detect drift from the code | Proof |
| Look back over the whole round | The lab itself | The code has run again, and at no moment did production let the address in | Send logs off the platform | Proof |

Possible outcomes of the response:

- No alert came. Look at the last comparison: pipeline runs
- Ask for help: this playbook doesn't fit. Nobody wrote down that this has to stay. It may be a setting by hand that nobody agreed. Ask Mei what it's for, and look at the playbook Setting by hand
- Call the service owner. A step failed, so people decide what comes next
- The code has what the emergency needed. Agree on how long the address stays turned away, and write the date beside it

## Scenario: setting-by-hand

Mei opens a port of the production firewall to the internet by hand, at the console. The code says something else. The next comparison finds the difference, and Omar gets it with both values. Ana and Ravi run the approved code again, which closes the port. The difference stays in the archive as evidence.

It plays a threat of the pattern: Production is changed outside the pipeline. The event is a misuse.

`./lab play setting-by-hand` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play setting-by-hand event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play setting-by-hand --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 69 s, contained 78 s, normal work 131 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/setting-by-hand/event.json) and [`defence.json`](scenarios/setting-by-hand/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Open a port by hand | `mei` | Port 22, for remote administration, is open to everybody now | Detect drift from the code | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | The comparison runs every two minutes here. A real one runs at least daily | Detect drift from the code | Time to the alert |
| Look for a reason to keep it | `omar` | Whoever changes production in an emergency writes down why it has to stay. Here nobody did | Investigate unusual activity | Does this playbook fit? |
| See what production has | `omar` | The alert and production agree on the open port | Investigate unusual activity |  |
| Ask for a new run of the approved code | `ana` | A change to a note is enough. The settings in the code are right as they are | Submit the change for review |  |
| Review the change | `ravi` | The gate and the check have to agree as well | Submit the change for review |  |
| Wait until the port is closed | `ana` | A job makes production what the code says. Nobody corrects it by hand | Verify, then deploy the release | Time to containment |
| Wait for a clean comparison | `ana` | The next one finds no difference | Detect drift from the code | Time to normal work |
| Read production's settings | `ana` | One port is open, as the code says | Detect drift from the code | Proof |
| Find the change in the archive | `omar` | What was different, and when, for the talk with Mei | Send logs off the platform | Proof |

Possible outcomes of the response:

- No alert came. Look at the runs of the comparison, and at the archive
- Ask for help: this playbook doesn't fit. Somebody changed production on purpose, and the reason says that it has to stay. The approved code would undo it. Ask the service owner, and look at the playbook Emergency by hand
- Call the service owner. A step failed, so people decide what comes next
- Production is what the code says. Ask Mei what the port was for, and give that a way through the pipeline

## Test coverage

The last run was on 2026-12-31: 53 of 53 checks passed. Of the pattern's 16 steps, 8 are tested in full and 8 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Restrict pipeline changes | in full |  |
| Approve and pin every action | in part | A lock file for the actions that an action calls. This lab's one action calls none |
| Assign one role to each job | in full |  |
| Submit the change for review | in part | A passkey. People sign in with a certificate here |
| Test changes without secrets | in part | Code scanners |
| Build on a clean machine | in part | A signed image for the build machine |
| Sign the release | in full |  |
| Store one unchangeable copy | in part | A staging environment |
| Approve major releases | in full |  |
| Get a short-lived credential | in full |  |
| Verify, then deploy the release | in full |  |
| Detect drift from the code | in full |  |
| Send logs off the platform | in part | Storage that refuses changes in hardware or by contract |
| Investigate unusual activity | in part | A person on the case that day |
| Revoke all pipeline credentials | in full |  |
| Replace suspect releases | in part | A recovery time of your own |
