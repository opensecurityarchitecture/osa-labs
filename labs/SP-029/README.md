<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-029 Zero Trust Architecture

One gateway in front of four applications that nobody reaches directly. A decision point answers for each person, computer and application, device management reports on the computers, and a grant lasts 15 minutes.

It builds [SP-029 Zero Trust Architecture](https://www.opensecurityarchitecture.org/patterns/sp-029/) with Keycloak, Gitea, SPIRE and nftables.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 6 GB of memory and 9 GB of free disk. The first run downloads about 950 MB. In our last run the VM used 2.4 GB at rest and at most 2.9 GB during the checks. Beside labs that are already up, this one adds 0.2 GB.

```
./lab install SP-029
./lab up SP-029
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-029` starts SP-010, SP-032, SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-029` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-032 Modern Authentication](../SP-032/) | `signin-config.osa.test:8443`, image `osa-signin:lab` | The sign-in service with its approved settings, and the staff with their passkeys. This lab proposes the gateway there, and a second person approves it |
| [SP-057 Workload Identity and Secrets](../SP-057/) | SPIFFE identities for `access-gateway`, `decision-point`, `device-health`, `plans`, `office-apps`, `plans-data`, `decision-log` | SPIRE issues the identities of the programs. The lab's certificate authority signs the rest |
| [SP-058 Software Supply Chain](../SP-058/) | `code.osa.test:8443`, `code.osa.test:8444` | The code server holds the access policy, a second person approves each change, and its build machine tries every refusal |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Ana Cody | Developer | `./lab as ana` | Read the confidential plans, the news and the trial application |
| Noor Finch | Security Architect | `./lab as noor` | Read and change the plans. Noor approves changes to the access policy as the security architect |
| Ines Steward | Service Owner | `./lab as ines` | Propose a change to the access policy, and approve somebody else's. Ines owns the plans |
| Hana Hyer | Human Resources | `./lab as hana` | Read the plans, and write the news |
| Dora Bell | Service Desk | `./lab as dora` | Read the news. The policy doesn't name Dora for the plans |
| Mei Decker | Platform Engineer | `./lab as mei` | Open the repair tools, also through the emergency accounts, and propose or approve policy changes |
| Omar Vigil | Security Operations | `./lab as omar` | Read every decision and alert, mark a computer as infected or lost, close sessions, and extend them in an outage |
| Kit Probert | Penetration Tester | `./lab as kit` | Attack from outside, with a copy of Ana's session cookies and no company computer |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `work`, on every desk | The command `work` is a browser on a company computer, the computer's own health report, and the tools for the policy and for security operations. AWAY=1 in front of ./lab puts the computer outside the office |
| The access gateway | `https://access-gateway.osa.test:8443` | The only way to the applications `plans`, `news`, `trial` and `repairs`, from the office and from outside |
| The access policy | `https://code.osa.test:8443/access/policy` | The lists in `policy.json`, the rules that read them and the tests that every change has to pass |
| Decision log | `~/.osa-labs/evidence/sp-029/store/records.jsonl` | Each decision with the person, computer, application, signals and policy version, and each session that followed. Every line carries the hash of the line before it |
| Alerts | `~/.osa-labs/evidence/sp-029/store/alerts.jsonl` | An infected computer, a session that nobody decided about, a source that went quiet, a policy change and each use of an emergency account |

## Exercises

| Command | Expected result |
| --- | --- |
| `for p in ana noor hana dora ines mei; do ./lab as $p office enrol; done` | A passkey and a spare key for each of them, made with the code on their phone |
| `./lab as ana work report > /dev/null; ./lab as ana work open plans` | One sign-in with the passkey, a decision, and the plans that Ana may read |
| `./lab as dora work open plans; ./lab as omar work decisions 1` | A refusal for Dora, and the decision in Omar's log with its reason |
| `./lab as ana work direct` | The applications, the data and the decision point don't answer a computer in the office |
| `./lab as ana work open news > /dev/null; ./lab as kit work stolen news` | Kit has the cookies and not the computer, so the gateway refuses |
| `./lab as ana work report --unwatched > /dev/null; ./lab as ana work open plans; ./lab as ana work open news; ./lab as ana work report > /dev/null` | The confidential plans are refused while the news still opens. A new report puts it right |
| `./lab as ana work download plans/1/drawing 40 & sleep 12; ./lab as omar work risk ana high; wait; ./lab as omar work risk ana low` | The download stops within seconds of the mark, and Ana's sign-in ends as well |
| `./lab as ines work propose admit-everybody "It saves work" > /dev/null; ./lab as noor work approve last; ./lab as ines work withdraw last` | The build and the decision point both refuse the change, so nobody can approve it |
| `./lab as ines work propose dora-joins "Dora takes the calls about the move" > /dev/null; ./lab as noor work approve last; sleep 8; ./lab as dora work report > /dev/null; ./lab as dora work open plans; ./lab as ines work propose dora-leaves "The move is done" > /dev/null; ./lab as noor work approve last` | The application opens for Dora seconds after the approval. The list is empty, since no plan names Dora as a reader. The second change closes the application again |
| `./lab as mei work emergency emergency-1 repairs; sleep 2; ./lab as omar work alerts 3` | The repair tools open without the decision point and without the sign-in service, and Omar has an alert |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| [Keycloak](https://github.com/keycloak/keycloak) | Sign-in service: OpenID Connect, passkeys and account provisioning | Apache-2.0 |
| nftables | Firewall between the network zones | part of Linux |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Outside | `access-gateway.osa.test` | 8443 | People open their applications from home and on the road |
| Users | `access-gateway.osa.test` | 8443 | The same way from the office, with the same checks |
| Administration | `access-gateway.osa.test` | 8443 | The same for administrators, and the emergency way |
| `sign-in-server.osa.test` | `access-gateway.osa.test` | 8443 | The sign-in service says that a session has ended |
| `decision-point.osa.test` | `access-gateway.osa.test` | 8444 | The decision point ends sessions, or asks for new decisions |
| Security | `access-gateway.osa.test` | 8444 | Security operations read and close the open sessions |
| `plans.osa.test` | `access-gateway.osa.test` | 8445 | The connector of the plans calls out for work |
| `office-apps.osa.test` | `access-gateway.osa.test` | 8445 | The connector of the smaller applications does the same |
| `access-gateway.osa.test` | `decision-point.osa.test` | 8443 | One question for each application, person and computer |
| `access-gateway.osa.test` | `device-health.osa.test` | 8443 | The reports that computers sign go on to device management |
| `device-health.osa.test` | `decision-point.osa.test` | 8443 | Signed events on the computers' health |
| `plans.osa.test` | `decision-point.osa.test` | 8443 | The connector fetches the keys that sign grants |
| `office-apps.osa.test` | `decision-point.osa.test` | 8443 | The same keys |
| `plans-data.osa.test` | `decision-point.osa.test` | 8443 | The same keys, for the check of each record |
| `plans.osa.test` | `plans-data.osa.test` | 8443 | The one application that may ask for the plans |
| `decision-point.osa.test` | `signin-config.osa.test` | 8443 | The decision point ends the sign-in of whoever has an infected computer |
| Security | `device-health.osa.test` | 8443 | Security operations mark a computer as infected or lost |
| `access-gateway.osa.test` | `decision-log.osa.test` | 8443 | Records of sessions and requests |
| `decision-point.osa.test` | `decision-log.osa.test` | 8443 | Records of every decision |
| `device-health.osa.test` | `decision-log.osa.test` | 8443 | Records of reports and marks |
| `plans.osa.test` | `decision-log.osa.test` | 8443 | Records of grants that a connector refused |
| `office-apps.osa.test` | `decision-log.osa.test` | 8443 | The same |
| `plans-data.osa.test` | `decision-log.osa.test` | 8443 | Records of what was read and refused |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.10.82` | `access-gateway.osa.test` | One way in to every application: a computer, a person and a grant for each |
| `10.77.40.120` | `decision-point.osa.test` | Decides who may open which application, on which computer, and signs the grants |
| `10.77.50.92` | `device-health.osa.test` | The inventory of computers, their reports, and what security operations say about them |
| `10.77.30.60` | `plans-data.osa.test` | The data behind the plans, which answers one application |
| `10.77.20.160` | `plans.osa.test` | Confidential plans, which only the connector beside them reaches |
| `10.77.20.161` | `office-apps.osa.test` | Three smaller applications with one connector |
| `10.77.60.100` | `decision-log.osa.test` | The records of decisions and sessions, each line tied to the one before |

## Scenario: many-records

Ana may read the plans and the leases, and needs one or two in a day. Ana opens 24 leases, one after the other. Omar hears that one person read far more than usual. Noor looks for an agreement. With one, Ana works on. Without one, Omar ends Ana's sessions, and Ines and Noor close the plans to Ana while everything else stays open.

It plays a threat of the pattern: A person with valid access copies data. The event is a misuse.

`./lab play many-records` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play many-records event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play many-records --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | Back story | With the response | Without it |
| --- | --- | --- | --- |
| 2026-12-31 | `unannounced` | 2 of 2 proofs held (alert 3 s, contained 14 s, normal work 16 s) | 1 of 2 proofs held |
| 2026-12-31 | `agreed` | 1 of 1 proofs held (alert 2 s) | 1 of 2 proofs held |

The same event can have different reasons behind it. The records hold the reason, and the right response depends on it. `./lab play many-records --story agreed` picks one, and the first in the table plays when you name none. Reading the table before you play the response yourself gives the answer away.

| Back story | What happened | The right end of the response |
| --- | --- | --- |
| `unannounced` | Ana copies the leases, and nobody agreed to it. The records don't say why | The plans are closed to Ana |
| `agreed` | Ines asked Ana to take the leases to the lawyer, and Noor wrote that beside the first one | The copying was agreed |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/many-records/event.json) and [`defence.json`](scenarios/many-records/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Open every lease | `ana` | Each page is allowed, so nothing refuses it | Call the data service | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It counts the records that one person read within two minutes. Fifteen is far above anybody's usual work here | Record every decision | Time to the alert |
| Look for an agreement | `noor` | Whoever looks after the plans writes it beside the first lease. Look before you act: an alert about volume says nothing about the reason | Call the data service | Does this playbook fit? |
| Let Ana work on | `ana` | Nothing was closed, so the plans still open | Ask for a decision | Proof |
| Close Ana's sessions | `omar` | What is running ends within seconds. Ana can sign in again, so the next two steps have to follow | End the open sessions |  |
| Ask to close the plans to Ana | `ines` | The owner of the plans asks for it. The change is for this one application, so Ana's other work goes on | Request the application |  |
| Approve the change | `noor` | The second person. The build and the decision point try the new policy first | Request the application |  |
| Try the plans as Ana | `ana` | The decision point has the new policy within seconds | Ask for a decision | Time to containment |
| Open the news as Ana | `ana` | Ana's other work goes on, because nobody has shown that Ana did anything wrong | Ask for a decision | Proof |
| Open the plans as Hana | `hana` | The others work as before | Ask for a decision | Time to normal work |
| Try the plans as Ana again | `ana` | They stay closed, also after a new sign-in | Ask for a decision | Proof |

Possible outcomes of the response:

- No alert came. Read the data service's records for who opened the leases, and mend the alert
- The copying was agreed. Nobody was cut off. Next time, tell security operations before work like this begins
- Call the owner of the plans. A step failed, so people decide what comes next
- The plans are closed to Ana. The records say what Ana read, and they can't say why. Ask Ana, together with HR, before anybody decides what it was. Keep the records as they are

## Test coverage

The last run was on 2026-12-30: 77 of 77 checks passed. Of the pattern's 16 steps, 9 are tested in full and 7 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Set the access policy | in part | A rule in report-only mode before it counts, and rules in a language that can do nothing else |
| Give each device an identity | in part | A TPM or secure enclave that keeps the key. Here it's a file, which can be copied |
| Close the old network route | in part | A VPN to take away, which the lab never had |
| Request the application | in full |  |
| Sign in with a passkey | in part | The same with a browser and a hardware key |
| Confirm the user's identity | in full |  |
| Ask for a decision | in full |  |
| Report the device's health | in part | An EDR and a management product. The computer reports on itself here |
| Grant one session | in full |  |
| Connect to one application | in full |  |
| Call the data service | in full |  |
| Record every decision | in part | The SIEM, which SP-031's lab brings |
| End the open sessions | in full |  |
| Limit sessions in an outage | in full |  |
| Open emergency access | in part | A hardware key in a safe, and the drill with it |
| Rebuild the decision point | in full |  |

## Notes

- The gateway, the decision point and the connectors are small programs that you can read. The decision point answers the AuthZEN interface, so a product that speaks it could take its place.
- The rules are written in Python, and a language with fewer powers is safer for them. The decision point holds the key that signs grants, so it tries a proposed list with the approved rules, and a proposal's own code runs on the build machine alone until somebody approves it.
- The key of a computer's certificate is a file here, and whoever copies the file has the computer. In production the key is made in the TPM or the secure enclave and stays there.
- The health report comes from the computer itself, signed with its key. In production the management and EDR products say these things, since a computer that somebody took over can sign anything.
- Put new keys in the safe after each use of an emergency account: delete `~/.osa-labs/sp-029/safe/emergency-1.*` and run `./lab up SP-029` again.
