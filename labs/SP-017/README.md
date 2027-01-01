<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-017 Network Zones and Segmentation

A policy manager for the lab's firewall. The rules are text in a repository, and go live after a check and a second person's approval. Eight machines in seven zones show what a rule lets through, over IPv4 and IPv6, and what it stops.

It builds [SP-017 Network Zones and Segmentation](https://www.opensecurityarchitecture.org/patterns/sp-017/) with nftables, Gitea, SPIRE and PostgreSQL.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 7 GB of free disk. The first run downloads about 550 MB. In our last run the VM used 1.5 GB at rest and at most 1.9 GB during the checks. Beside labs that are already up, this one adds 0.2 GB.

```
./lab install SP-017
./lab up SP-017
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-017` starts SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-017` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | image `osa-service:lab`, SPIFFE identities for `policy`, `zone-firewall`, `flow-records`, `ledger`, `ledger-db-guard` | SPIRE issues the identities of the policy manager, the firewall's program, the records and the ledger. The lab's certificate authority signs the certificates of the servers and the people |
| [SP-058 Software Supply Chain](../SP-058/) | `code.osa.test:8443` | The code server keeps the network's rules: a rule goes live from the main branch, after a check and a second person's approval |

## Required by

These labs require this one, and `./lab up` starts it for them:

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-016 DMZ Module](../SP-016/) | `policy.osa.test:8443`, image `osa-zones:lab` | The register of rules, with its two people, decides for both firewalls. The policy manager signs one set, and each firewall loads its part |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Noor Finch | Security Architect | `./lab as noor` | Propose and approve firewall rules, question a connection, and read the traffic records |
| Nils Wall | Network Administrator | `./lab as nils` | Propose and approve firewall rules, reload the approved set, and roll back to the previous one. Nils can't change a traffic record |
| Omar Vigil | Security Operations | `./lab as omar` | Read the traffic records and their alerts, and isolate a zone at the firewall itself |
| Ines Steward | Service Owner | `./lab as ines` | Own the ledger, and receive a notice when one of its rules is about to end |
| Ana Cody | Developer | `./lab as ana` | Use an office computer: open the ledger, install a signed package, and probe other systems |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `zones`, on the desks of Noor, Nils, Omar and Ines | The command `zones` signs in to the policy manager, the code server, the records and the firewall with that person's certificate |
| Firewall rules | `https://code.osa.test:8443/network/rules` | One file for each zone, beside the plan of the machines and their owners |
| The ledger | `https://ledger.osa.test:8443` | The application that people open from the users' zone. It asks who they are |
| Flow records | `~/.osa-labs/sp-017/records/records.jsonl` | Every connection that the firewall let through or refused, with both names |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as ana try ledger 8443; ./lab as ana try ledger-db 5432` | The ledger opens. Its database doesn't answer, because no rule leads there from a user's device |
| `./lab as ana try ledger 8443 6; ./lab as ana try ledger-db 5432 6` | The same two answers. A rule set that forgets IPv6 leaves a second way in |
| `./lab as ana try desktop-1 445` | Two computers in the users' zone don't reach each other |
| `./lab as nils zones rule propose no-end-date; sleep 8; ./lab as noor zones rule list` | The policy manager says on the pull request what is missing, and the merge stays shut |
| `./lab reach` | An unknown machine stands in each zone and tries every port. What it finds open is what the rules say |
| `./lab as omar zones isolate old an exercise; ./lab as omar zones release old` | Under a second, and a list of what stops. Open sessions end too |
| `./lab as omar zones flows refused` | Who tried what, with the names of both machines |
| `./lab as omar zones alerts` | A server that tried a door it has no rule for, an administration port tried from outside the gateway, and two servers that connect for the first time |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| nftables | Firewall between the network zones | part of Linux |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Administration | `code.osa.test` | 8443 | Architects and network administrators propose and approve rules |
| Administration | `flow-records.osa.test` | 8443 | Architects and network administrators read the traffic |
| Administration | `zone-firewall.osa.test` | 8445 | The policy manager sends the approved rules |
| Security | `zone-firewall.osa.test` | 8445 | Security operations cuts a zone off, or loads the approved rules directly |
| Security | `policy.osa.test` | 8443 | Security operations reads the plan and the rules |
| Users | `policy.osa.test` | 8443 | An owner reads which rules end soon |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.40.110` | `updates.osa.test` | The update server, with signed packages |
| `10.77.50.80` | `policy.osa.test` | The policy manager: checks and signs the rules of the zones |
| `10.77.50.1` | `zone-firewall.osa.test` | The program on the firewall that loads the approved rules |
| `10.77.30.30` | `ledger-db.osa.test` | PostgreSQL: the ledger, behind a firewall of its own |
| `10.77.30.31` | `reports.osa.test` | The ledger database's neighbour, which makes the monthly reports |
| `10.77.20.110` | `ledger.osa.test` | The ledger that people open from their desks |
| `10.77.70.60` | `desktop-1.osa.test` | An office computer |
| `10.77.70.61` | `desktop-2.osa.test` | Another office computer |
| `10.77.110.60` | `test-2.osa.test` | A test machine, with no passwords on it |
| `10.77.100.60` | `test-1.osa.test` | A test machine, with no passwords on it |
| `10.77.60.60` | `flow-records.osa.test` | The records of the traffic between zones |

## Scenario: path-by-hand

Somebody opens a path between two zones at the firewall itself, for a quick test, and forgets it. No request names it. The policy manager compares the live rules with the approved ones, and Omar gets the difference. Nils loads the approved rules again, which closes the path. Then every zone is tested against the register.

It plays these threats of the pattern: An old rule leaves a path between zones. An attacker changes the zone rules. The event is a mistake.

`./lab play path-by-hand` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play path-by-hand event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play path-by-hand --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 2 of 2 proofs held (alert 3 s, contained 4 s, normal work 5 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/path-by-hand/event.json) and [`defence.json`](scenarios/path-by-hand/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| A rule is added at the firewall by hand | The lab itself | One test machine now reaches another in a zone of its own, on the port for file shares | Enforce one zone at a time | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It has the rule that is live and that nobody approved | Record and check the traffic | Time to the alert |
| See which rule it is | `noor` | The rule goes into the case before it disappears | Check every connection | Does this playbook fit? |
| Load the approved rules again | `nils` | One command puts the whole set back, so nobody edits the firewall by hand | Enforce one zone at a time, Remove old rules | Time to containment |
| Compare again | `noor` | The firewall has what was approved, and nothing else | Check every connection | Time to normal work |
| Try the path again | The lab itself | The first test machine no longer reaches the second | Test that the boundaries hold | Proof |
| Test every zone against the register | The lab itself | An unknown machine in each zone tries every address. It finds what the register says | Test that the boundaries hold | Proof |

Possible outcomes of the response:

- No alert came. Look at the policy manager's comparison
- Ask for help: this playbook doesn't fit. The live rules are the approved ones. Somebody may have mended it, or the comparison is wrong. Ask Noor, who approves the rules
- Call the service owner. A step failed, so people decide what comes next
- The network is what was approved. Ask who had a hand on the firewall, and what the test needed. A path with an end date would do

## Together with SP-037

`./lab up SP-037 SP-017` puts both on one network. SP-037's broker becomes the one way to a server's administration port. SP-017's rule for that port names the broker, so the firewall turns away an administrator's own computer and every other machine in the administration zone.

The last run was on 2026-12-30: 6 of 6 checks passed.

| Control | Checks |
| --- | --- |
| Single access route | The broker reaches the server's administration port, and an administrator's own computer doesn't. The records name the broker as the one that connected. A connection through the broker raises no alarm about an administration port. The broker reaches the servers that a rule names, and no others. A zone that is cut off is closed to the broker as well. After the release the broker reaches it again |

## Test coverage

The last run was on 2027-01-01: 53 of 53 checks passed. Of the pattern's 16 steps, 7 are tested in full and 7 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| List what each system needs | in part | 60 days of records with a month-end. The lab has minutes |
| Group systems into zones | in full |  |
| Approve each rule | in full |  |
| Enforce one zone at a time | in full |  |
| Assign each device to a zone | in part | 802.1X, the quarantine network and ARP inspection |
| Check every connection | in part | Ten servers. The lab has six behind these rules |
| Sign in at the directory | not tested | A directory with Kerberos and LDAP |
| Use the shared services | in part | DNS and time |
| Open one application | in full |  |
| Check the calling workload | in full |  |
| Single access route | in part | The gateway itself, which SP-037's lab builds |
| Separate administration by tier | not tested | Accounts and workstations for each tier |
| Record and check the traffic | in full |  |
| Test that the boundaries hold | in part | A yearly penetration test |
| Remove old rules | in part | Six months. A day in the lab lasts ten seconds |
| Isolate the affected zone | in full |  |

## Notes

- A day in the lab is ten seconds, so an owner hears 70 seconds before a rule ends. End dates are real times.
- The firewall of the lab network does the work for every lab. SP-017's rules decide about SP-017's eight machines alone, so an exercise here cuts no other lab off. Until the first approved rules are loaded, those machines reach nothing.
- To take a rule all the way: `./lab as nils zones rule propose reports-to-ledger` gives a number, Noor approves it with `zones rule approve N`, and Nils merges it with `zones rule merge N`. Seconds later `./lab as omar zones flows allowed` can show the connection. `./lab as nils zones rollback why` takes the rule away and opens the pull request that says so in the repository.
- The shared zone only logs at first, as the pattern advises for a new zone. Its log-only mode ends after 30 days. Propose a change to its mode to make it block.
