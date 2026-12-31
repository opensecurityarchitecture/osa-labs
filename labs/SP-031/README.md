<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-031 Security Monitoring and Response

A monitoring platform of its own. Two machines and the archive send every record off within seconds. A detection engine finds the attack, a program adds what an analyst would look up, and a signed list says what a machine may do alone.

It builds [SP-031 Security Monitoring and Response](https://www.opensecurityarchitecture.org/patterns/sp-031/) with Wazuh, Fluent Bit, Versity S3 Gateway, Gitea, SPIRE and OpenSSH.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 12 GB of memory and 12 GB of free disk. The first run downloads about 2.2 GB. In our last run the VM used 5.5 GB at rest and at most 5.9 GB during the checks. Beside labs that are already up, this one adds 0.3 GB.

```
./lab install SP-031
./lab up SP-031
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-031` starts SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-031` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | image `osa-service:lab`, SPIFFE identities for `laptop-2`, `billing`, `arrivals`, `console`, `automation`, `isolation`, `rules-pipeline`, `cases`, `platform-watch` | SPIRE issues the identities of the platform's programs. The lab's certificate authority signs the certificates of the log agents, the collector and the archive |
| [SP-058 Software Supply Chain](../SP-058/) | `code.osa.test:8443` | The code server keeps the detection rules: a rule goes live from the main branch, after a test and a second person's approval |

## Required by

These labs require this one, and `./lab up` starts it for them:

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-049 AI in Security Operations](../SP-049/) | `console.osa.test:8443`, image `osa-monitor:lab` | Its alerts, its archive, its isolation controls and the signed list of what may happen without a person |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Omar Vigil | Security Operations | `./lab as omar` | Triage the alerts, search the archive, and order an isolation |
| Yara Rule | Detection Engineer | `./lab as yara` | Propose a detection rule, and take over an alert that Omar doesn't answer |
| Grace Sealey | Security Manager | `./lab as grace` | Read the list of actions that a machine may take alone. It carries Grace's signature |
| Mei Decker | Platform Engineer | `./lab as mei` | Administer both machines, register a planned change, and respond when the platform itself fails |
| Ana Cody | Developer | `./lab as ana` | Use the laptop. Every command that Ana runs with administrator rights is on record |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `soc`, on the desks of the monitoring team | The command `soc` signs in to the alert queue, the isolation controls, the cases and the archive, with a certificate that the company's sign-in knows nothing about |
| The detection engine | `https://localhost:8443` | Wazuh's own dashboard. Its rules come from the repository |
| Raw records | `~/.osa-labs/evidence/sp-031/events.jsonl` | What the machines sent, each with its own time and the time it arrived |
| Isolation orders and call-outs | `~/.osa-labs/evidence/sp-031/` | What the isolation controls were asked and what they answered, and who was called |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as omar soc sources` | Three sources, each with an owner and a time of a few seconds ago |
| `./lab as mei ssh billing.osa.test doas usermod -aG wheel nobody; for i in $(seq 45); do ./lab as omar soc alerts \| grep 'Administrator rights' && break; sleep 3; done; ./lab as mei ssh billing.osa.test doas gpasswd -d nobody wheel` | One alert, about a minute later. `soc alert` with its number shows who did it, whose machine it is, and what that person may do |
| `./lab as mei soc change billing 5 accounts a new administrator` | A planned change to the accounts. The same command within five minutes gives an alert that closes itself, and calls nobody. Anything else that Mei does there still calls Omar |
| `./lab as mei soc --company alerts` | A refusal, and an alert that names Mei |
| `./lab as omar soc rule edit password-file` | A refusal, and an alert. Rules change in the repository |
| `./lab as omar soc isolate billing` | A refusal that names the owner to call |
| `./lab as grace soc allowed` | A short list. Change a word in it, and nothing is automatic any more |
| `./lab as omar soc hunt 'Accepted publickey' --not ' from [0-9]+.[0-9]+.50.'` | Who signed in from anywhere but the administrators' zone. Ana does, on her own laptop |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Fluent Bit](https://github.com/fluent/fluent-bit) | Ships logs | Apache-2.0 |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| nftables | Firewall between the network zones | part of Linux |
| [OpenSSH](https://github.com/openssh/openssh-portable) | Remote administration, with certificates | BSD, and freer |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |
| [Versity S3 Gateway](https://github.com/versity/versitygw) | S3 storage with object lock, for records that nobody may change | Apache-2.0 |
| [Wazuh](https://github.com/wazuh/wazuh) | SIEM: collects the records and searches them with detection rules | AGPL-3.0 for the engine, GPL-2.0 for the rest |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| `laptop-2.osa.test` | `collector.osa.test` | 24224 | The laptop sends its log |
| `billing.osa.test` | `collector.osa.test` | 24224 | The billing server sends its log |
| `archive.osa.test` | `collector.osa.test` | 24224 | The archive sends its own log |
| `collector.osa.test` | `archive.osa.test` | 8443 | One copy of every record goes to the archive |
| `arrivals.osa.test` | `archive.osa.test` | 8443 | The archive is compared with its digests |
| Security | `archive.osa.test` | 8443 | Analysts search the archive, and can only read |
| Security | `isolation.osa.test` | 8443 | Orders to the isolation controls, which sit on the firewall |
| Security | `cases.osa.test` | 8443 | The queue opens a case, and analysts read it |
| `rules-pipeline.osa.test` | `code.osa.test` | 8443 | The pipeline reads the rules and says what came of the test |
| Security | `code.osa.test` | 8443 | Detection engineers propose a rule, and a second person approves it |
| `platform-watch.osa.test` | `arrivals.osa.test` | 8443 | A test event goes in |
| `platform-watch.osa.test` | `console.osa.test` | 8443 | and has to come out |
| Administration | `console.osa.test` | 8443 | A company administrator who tries the monitoring sign-in is refused there, so that there's a record |
| Administration | `cases.osa.test` | 8443 | Platform engineers register a planned change |
| Administration | `billing.osa.test` | 22 | Platform engineers sign in to the server |
| Administration | `laptop-2.osa.test` | 22 | and to the laptop |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.40.100` | `cases.osa.test` | The case system, where an incident begins |
| `10.77.50.70` | `platform-watch.osa.test` | The program that watches the monitoring itself |
| `10.77.20.100` | `billing.osa.test` | A server that the company can't do without, reached over SSH |
| `10.77.70.51` | `laptop-2.osa.test` | Ana's laptop. Administrators reach it over SSH |
| `10.77.60.1` | `isolation.osa.test` | The isolation controls, on the firewall itself |
| `10.77.60.10` | `collector.osa.test` | Fluent Bit: every record comes in here |
| `10.77.60.11` | `arrivals.osa.test` | The program that counts what each source sends |
| `10.77.60.12` | `console.osa.test` | The alert queue |
| `10.77.60.13` | `automation.osa.test` | The program that adds facts to an alert and orders an isolation |
| `10.77.60.14` | `rules-pipeline.osa.test` | The program that tests each rule and puts it live |
| `10.77.90.10` | `archive.osa.test` | Versity S3 Gateway: the copy of the logs that nobody can delete |

## Attacks and detections

[The virtual SOC](../../soc/) comes with this lab. `./lab detect` runs each attack and measures the time to detection.

| Detection rule | Log source | Folder in `detections/` |
| --- | --- | --- |
| Administrator rights given | The system logs of the machines | `administrator-rights` |
| Log archive tampered with | The system logs of the machines | `archive-tampering` |
| Company account at the monitoring sign-in | The system logs of the machines | `company-account` |
| Order to the isolation controls refused | The system logs of the machines | `order-refused` |
| Password file read with administrator rights | The system logs of the machines | `password-file` |
| Rule changed outside the repository | The system logs of the machines | `rule-edit` |
| Log source silent | The system logs of the machines | `source-silent` |
| Test event | The system logs of the machines | `test-event` |

## Scenario: silent-path

The billing server loses its way to the archive. It works, its agent runs, and ten payments go through. The alert is the same as for an agent that stopped. Omar asks the server team first, and the agent runs. The network team gives the server its way back, and the missing records arrive.

It plays a threat of the pattern: A log source goes silent and nobody notices. The event is a fault.

`./lab play silent-path` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play silent-path event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play silent-path --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 108 s, contained 109 s, normal work 217 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/silent-path/event.json) and [`defence.json`](scenarios/silent-path/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The billing server loses its way to the others | The lab itself | A mistake on the network. The server and its agent run on |  | The clock starts |
| Ten payments go through | The lab itself | Their records wait on the server's own disk |  |  |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | The server is quiet for 40 seconds, which stand for an hour here | Report silent log sources | Time to the alert |
| See whose server it is | `omar` | The alert names the owner, whom Omar calls | Report silent log sources, Add facts to each alert |  |
| Look who is on the server | `omar` | The isolation controls sit on the firewall, so they still reach it. Nobody is signed in | Save the state, then isolate |  |
| Ask whether the agent runs | The lab itself | The server team looks at the machine itself. The agent runs, and can't reach the archive |  | Does this playbook fit? |
| Give the server its way back | The lab itself | The network team's work, which the lab does for them |  | Time to containment |
| Wait until the server is heard again | `omar` | Its open connection needs about as long to come back as it was away | Report silent log sources | Time to normal work |
| Write down the decision | `omar` | With the true reason, for whoever reads the alert later | Decide on each alert |  |
| Count the ten payments | The lab itself | Each one has arrived, with the time at which it happened | Send logs off the system | Proof |
| Find the decision beside the alert | `omar` | The next analyst sees what was wrong | Decide on each alert | Proof |

Possible outcomes of the response:

- No alert came. Look at the list of sources, and at the time after which one counts as silent
- Call the service owner. A step failed, so people decide what comes next
- Ask for help: this playbook doesn't fit. The agent doesn't run, or it reaches the archive after all. Ask Ravi, who owns the server, and look at the playbook Silent server
- No record is missing. Find out who changed the network, and why nobody told security operations

## Scenario: silent-server

The billing server stops sending its records. It goes on working, and ten payments go through. Omar gets an alert that names the server and its owner. While no records come, Omar asks the server itself who is signed in there. The agent starts again, and the missing records arrive.

It plays a threat of the pattern: A log source goes silent and nobody notices. The event is a fault.

`./lab play silent-server` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play silent-server event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play silent-server --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 56 s, contained 58 s, normal work 63 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/silent-server/event.json) and [`defence.json`](scenarios/silent-server/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The billing server's agent stops | The lab itself | The records of ten payments stay on the server's own disk | Send logs off the system | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | The server is quiet for 40 seconds, which stand for an hour here | Report silent log sources | Time to the alert |
| See whose server it is | `omar` | The alert names the owner, whom Omar calls | Report silent log sources, Add facts to each alert |  |
| Ask whether the agent has stopped | The lab itself | The server team looks at the machine itself. A silent server can also mean a path that is shut |  | Does this playbook fit? |
| Look who is on the server | `omar` | The isolation controls reach it by another way than the records. Nobody is signed in | Save the state, then isolate | Time to containment |
| Start the agent again | The lab itself | The server team's work, which the lab does for them | Switch on the agreed logs |  |
| Wait until the server is heard again | `omar` | The list of sources says so by itself | Report silent log sources | Time to normal work |
| Write down the decision | `omar` | With the reason, for whoever reads the alert later | Decide on each alert |  |
| Count the ten payments | The lab itself | Each one has arrived, with the time at which it happened | Send logs off the system | Proof |
| Find the decision beside the alert | `omar` | The next analyst sees what was done | Decide on each alert | Proof |

Possible outcomes of the response:

- No alert came. Look at the list of sources, and at the time after which one counts as silent
- Call the service owner. A step failed, so people decide what comes next
- Ask for help: this playbook doesn't fit. The agent runs, so starting it changes nothing. Something may stand between the server and the archive. Ask Noor about the network, and look at the playbook Silent path
- No record is missing. Find out why the agent stopped

## Test coverage

The last run was on 2026-12-30: 55 of 55 checks passed. Of the pattern's 16 steps, 5 are tested in full and 11 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Choose what to record and detect | in part | The cost of each source |
| Limit the automatic actions | in full |  |
| Use a separate sign-in | in part | A FIDO2 key and a managed laptop. SP-010's lab tries the key |
| Test and approve each rule | in full |  |
| Switch on the agreed logs | in part | DNS and cloud control events |
| Send logs off the system | in part | An hour without the link. The lab waits under a minute |
| Keep a copy nobody can delete | in part | A separate account and building for the archive |
| Report silent log sources | in part | Half the usual volume, which needs weeks of ordinary days |
| Detect attacks and changes | in part | A baseline for each role |
| Add facts to each alert | in full |  |
| Order a limited isolation | in full |  |
| Save the state, then isolate | in part | A machine that encrypts its files, which is cut off first |
| Decide on each alert | in part | A person at 03:00 on a Sunday |
| Hand over to incident response | in full |  |
| Search for missed attacks | in part | Twelve months of logs |
| Report a platform failure | in part | A telephone. A file stands in for it |

## Notes

- The lab's hour is 40 seconds and its night is a minute, so that you can wait for them: a source is silent after 40 seconds, and the second person is called after 60.
- The rules pipeline changes one rule at a time, so the others go on watching. On 28 December 2026 we sent an event every two seconds while a new rule went live, and the engine found all 68. Loading every rule afresh stops the engine for about a minute, and the pipeline does that only on its first load or after a failure.
- The archive really does lock each record for twelve months. `./lab down` can still delete the folder, because it's root on this machine. In production the archive has an account, an administrator and a building of its own.
- The firewall cuts a machine off from every other zone, and ends the connections that are open. Two machines in the same zone still reach each other: in production the network switch or the agent on the machine closes that.
- A log agent says itself which machine it speaks for. The collector checks that it has a certificate of the lab, and doesn't compare the two yet.
