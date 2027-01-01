<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-074 High Availability and Disaster Recovery

A booking service at two sites: two zones at North that take over from each other by themselves, a standby at South that two people have to order into use, and a third place that votes and directs the traffic. Each site has its own keys, its own sign-in and its own copy of the bookings.

It builds [SP-074 High Availability and Disaster Recovery](https://www.opensecurityarchitecture.org/patterns/sp-074/) with PostgreSQL, Patroni, etcd, HAProxy, OpenBao, Versity S3 Gateway and nftables.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 6 GB of free disk. The first run downloads about 600 MB. In our last run the VM used 1.5 GB at rest and at most 1.7 GB during the checks. Beside labs that are already up, this one adds 0.9 GB.

```
./lab install SP-074
./lab up SP-074
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Lea Byers | Customer | `./lab as lea` | Book a stay, pay for it, and watch the page during a move |
| Mei Decker | Platform Engineer | `./lab as mei` | Run both sites: release a version, run the daily check, save and repair the old site's data, and restore a table. This everyday account can't order a move |
| Ines Steward | Service Owner | `./lab as ines` | Answer for the service: read its state, and decide whether saved bookings count |
| Mei Decker, critical account | Critical Administrator | `./lab as mei-critical` | Order a move or approve one, with a move key |
| Ines Steward, critical account | Critical System Owner | `./lab as ines-critical` | Order a move or approve one, as the second person |
| Omar Vigil | Security Operations | `./lab as omar` | Read the alerts, the state and the record of every move |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The booking service | `https://bookings.osa.test:8443` | One address in front of both sites. HAProxy sends customers to the site that failover control names. `stay` signs in, books, pays, watches the page and puts load on it |
| Failover control | `failover`, on the desks of Mei, Ines and Omar | The command `failover` reads the state, orders and approves a move, releases a version, checks the standby and restores a table. `failover help` lists its commands |
| The records | `~/.osa-labs/evidence/sp-074/log` | The log outside both sites: a file for each site, one for the third place, and the alerts |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as lea stay book 2 "sea view"; ./lab as lea stay list` | A booking whose number starts with the number of the lease |
| `./lab as mei failover check` | Sign-in and a read work at all four copies, and the standby's database refuses a write |
| `./lab as mei failover release 1.2` | One copy at the standby changes and fails its price check. The old version comes back, and three copies were never touched |
| `./lab as lea stay rush 10` | Exports are refused. Sign-in and payment are served |
| `./lab as mei failover order south --planned "without a move key"` | A refusal, and a record of it in the log |
| `./lab as mei-critical failover order south --planned "a rehearsal"; ./lab as ines-critical failover approve; ./lab as mei failover watch` | 5% of the traffic, then 25%, then the database and all of the traffic, in about half a minute |
| `./lab as mei-critical failover order north --planned "back again"; ./lab as ines-critical failover approve; ./lab as mei failover watch` | The same steps in the other direction |
| `./lab cut north; sleep 20; ./lab as omar failover alerts; ./lab as mei-critical failover order south --lost "North doesn't answer"; ./lab as ines-critical failover approve; ./lab as mei failover watch; ./lab as lea stay book 1` | The outside checks raise an alert, and nothing moves until two people order it. Then South takes bookings within seconds |
| `./lab cut north --mend; sleep 15; ./lab as mei failover save; ./lab as ines failover merge; ./lab as mei failover repair; ./lab as mei-critical failover order north --planned "North is repaired"; ./lab as ines-critical failover approve; ./lab as mei failover watch` | The bookings that only North has are saved and added before its databases are made again. Then the traffic returns in stages |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [etcd](https://github.com/etcd-io/etcd) | Holds the lease that says who may write. Two of its three members have to agree | Apache-2.0 |
| [HAProxy](https://github.com/haproxy/haproxy) | Load balancer: directs customers to a site, checks each server and refuses load in a set order | GPL-2.0-or-later |
| nftables | Firewall between the network zones | part of Linux |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [Patroni](https://github.com/patroni/patroni) | Follows the database that takes writes, and lets one copy at a time take over | MIT |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL |
| [Versity S3 Gateway](https://github.com/versity/versitygw) | S3 storage with object lock, for records that nobody may change | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Outside | `bookings.osa.test` | 8443 | Customers open the booking service. The director sends them to the site in use |
| `check-1.osa.test` | `failover.osa.test` | 8444 | An outside check reports what it saw |
| `check-2.osa.test` | `failover.osa.test` | 8444 | An outside check reports what it saw |
| `check-3.osa.test` | `failover.osa.test` | 8444 | An outside check reports what it saw |
| Third place | `booking-north-a.osa.test` | 8443 | The director passes customers on, and the release program checks each copy |
| Third place | `booking-north-b.osa.test` | 8443 | The director passes customers on, and the release program checks each copy |
| Third place | `booking-south-a.osa.test` | 8443 | The director passes customers on, and the release program checks each copy |
| Third place | `booking-south-b.osa.test` | 8443 | The director passes customers on, and the release program checks each copy |
| `booking-north-a.osa.test` | `payment-firm.osa.test` | 8443 | The booking service takes a payment |
| `booking-north-b.osa.test` | `payment-firm.osa.test` | 8443 | The booking service takes a payment |
| `booking-south-a.osa.test` | `payment-firm.osa.test` | 8443 | The booking service takes a payment |
| `booking-south-b.osa.test` | `payment-firm.osa.test` | 8443 | The booking service takes a payment |
| Site North | `bookings-db-south.osa.test` | 5432 | The databases at North follow the one at South after a move, and the booking service writes there |
| Site North | `bookings-db-south.osa.test` | 8008 | The databases ask each other for their state (Patroni) |
| Site South | `bookings-db-north-a.osa.test` | 5432 | The standby copy follows the database that takes writes, and the booking service writes there |
| Site South | `bookings-db-north-a.osa.test` | 8008 | The databases ask each other for their state (Patroni) |
| Site South | `bookings-db-north-b.osa.test` | 5432 | The standby copy follows the database that takes writes, and the booking service writes there |
| Site South | `bookings-db-north-b.osa.test` | 8008 | The databases ask each other for their state (Patroni) |
| Third place | `bookings-db-north-a.osa.test` | 8008 | Failover control reads the state of a database, and carries out an order (Patroni) |
| Third place | `bookings-db-north-a.osa.test` | 5432 | Failover control reads the old site's bookings before a repair, and the daily check tries a write |
| `copies.osa.test` | `bookings-db-north-a.osa.test` | 5432 | The program for the earlier copies follows every change |
| Third place | `bookings-db-north-b.osa.test` | 8008 | Failover control reads the state of a database, and carries out an order (Patroni) |
| Third place | `bookings-db-north-b.osa.test` | 5432 | Failover control reads the old site's bookings before a repair, and the daily check tries a write |
| `copies.osa.test` | `bookings-db-north-b.osa.test` | 5432 | The program for the earlier copies follows every change |
| Third place | `bookings-db-south.osa.test` | 8008 | Failover control reads the state of a database, and carries out an order (Patroni) |
| Third place | `bookings-db-south.osa.test` | 5432 | Failover control reads the old site's bookings before a repair, and the daily check tries a write |
| `copies.osa.test` | `bookings-db-south.osa.test` | 5432 | The program for the earlier copies follows every change |
| Site North | `lease-south.osa.test` | 2379 | A database renews or reads the lease (etcd) |
| `lease-north.osa.test` | `lease-south.osa.test` | 2380 | The three that hold the lease vote (etcd) |
| Site North | `lease-third.osa.test` | 2379 | A database renews or reads the lease (etcd) |
| `lease-north.osa.test` | `lease-third.osa.test` | 2380 | The three that hold the lease vote (etcd) |
| Site South | `lease-north.osa.test` | 2379 | A database renews or reads the lease (etcd) |
| `lease-south.osa.test` | `lease-north.osa.test` | 2380 | The three that hold the lease vote (etcd) |
| Site South | `lease-third.osa.test` | 2379 | A database renews or reads the lease (etcd) |
| `lease-south.osa.test` | `lease-third.osa.test` | 2380 | The three that hold the lease vote (etcd) |
| `lease-third.osa.test` | `lease-north.osa.test` | 2380 | The three that hold the lease vote (etcd) |
| `lease-third.osa.test` | `lease-south.osa.test` | 2380 | The three that hold the lease vote (etcd) |
| `site-code.osa.test` | `keys-north.osa.test` | 8200 | The daily check reads when this certificate ends |
| `site-code.osa.test` | `keys-south.osa.test` | 8200 | The daily check reads when this certificate ends |
| Site North | `site-log.osa.test` | 8443 | The programs send their records and alerts |
| Site South | `site-log.osa.test` | 8443 | The programs send their records and alerts |
| Third place | `site-log.osa.test` | 8443 | The programs send their records and alerts |
| `copies.osa.test` | `site-log.osa.test` | 8443 | The program for the earlier copies sends its records |
| Administration | `site-log.osa.test` | 8443 | The people on call read the alerts |
| Administration | `failover.osa.test` | 8443 | The people who run the service read its state, and two of them order a move |
| Administration | `site-code.osa.test` | 8443 | Releases, the daily check and the list of dependencies |
| Administration | `copies.osa.test` | 8443 | The earlier copies, and a restore |
| Security | `failover.osa.test` | 8443 | Omar reads the state and the record of the moves |
| Security | `site-code.osa.test` | 8443 | Releases, the daily check and the list of dependencies |
| Security | `copies.osa.test` | 8443 | The earlier copies, and a restore |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.60.110` | `site-log.osa.test` | The log outside both sites, and the alerts |
| `10.77.90.40` | `copies.osa.test` | The program that keeps earlier copies of the bookings |
| `10.77.90.41` | `copy-vault.osa.test` | Versity S3 Gateway: the earlier copies, which nobody can delete before their time |
| `10.77.130.10` | `booking-north-a.osa.test` | The booking service at North, copy a |
| `10.77.130.11` | `booking-north-b.osa.test` | The booking service at North, copy b |
| `10.77.130.20` | `bookings-db-north-a.osa.test` | The bookings, first zone at North (PostgreSQL and Patroni) |
| `10.77.130.21` | `bookings-db-north-b.osa.test` | The bookings, second zone at North |
| `10.77.130.30` | `lease-north.osa.test` | Etcd: one of three that hold the lease |
| `10.77.130.40` | `keys-north.osa.test` | North's own copy of the key service (OpenBao) |
| `10.77.130.50` | `site-help-north.osa.test` | The second check at sign-in, and the count of wrong passwords |
| `10.77.140.10` | `booking-south-a.osa.test` | The booking service at South, copy a |
| `10.77.140.11` | `booking-south-b.osa.test` | The booking service at South, copy b |
| `10.77.140.20` | `bookings-db-south.osa.test` | The standby copy of the bookings |
| `10.77.140.30` | `lease-south.osa.test` | Etcd: one of three that hold the lease |
| `10.77.140.40` | `keys-south.osa.test` | South's own copy of the key service (OpenBao) |
| `10.77.140.50` | `site-help-south.osa.test` | The second check at sign-in, and the count of wrong passwords |
| `10.77.150.10` | `bookings.osa.test` | The director: the address that customers use (HAProxy) |
| `10.77.150.20` | `failover.osa.test` | Failover control |
| `10.77.150.30` | `lease-third.osa.test` | Etcd: one of three that hold the lease |
| `10.77.150.40` | `site-code.osa.test` | The program that keeps both sites as the code has them |
| `203.0.113.90` | `payment-firm.osa.test` | The payment firm |
| `203.0.113.71` | `check-1.osa.test` | An outside check, on a network of its own |
| `203.0.113.72` | `check-2.osa.test` | An outside check, on a second network |
| `203.0.113.73` | `check-3.osa.test` | An outside check, on a third network |

## Scenario: site-cut-off

North loses its connection to everything else. Its machines still run, and its front desk goes on confirming bookings for a few seconds. Omar gets the alert, and two people order the move to South. When North is back, Mei saves the bookings that only North has, Ines decides that they count, and the service returns.

It plays these threats of the pattern: Split brain: both sites accept writes. Confirmed work is missing after a move. Power or the network fails at one site. The event is a fault.

`./lab play site-cut-off` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play site-cut-off event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play site-cut-off --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 4 of 4 proofs held (alert 11 s, contained 29 s, normal work 82 s) | 0 of 4 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/site-cut-off/event.json) and [`defence.json`](scenarios/site-cut-off/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| North's front desk takes bookings | The lab itself | A program inside North books again and again, and keeps each number that it was given |  |  |
| North is cut off | The lab itself | From outside it looks like a site without power |  | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | At least two outside networks have to see the fault | Report a failed site | Time to the alert |
| Look at the other site | `omar` | Its database answers and has the bookings. So the fault is at one site, and a move helps |  | Does this playbook fit? |
| Order the move | `mei-critical` | Nothing moves by itself. The order takes a move key, which an everyday account doesn't have | Order the move with two people |  |
| Approve the move | `ines-critical` | The second person | Order the move with two people |  |
| Follow the move | `mei` | North's lease ends first, then South's database takes writes, and then the customers follow | Stop writes at the old site, Move traffic to the standby |  |
| Book a stay at South | `lea` | Customers have the service again | Move traffic to the standby | Time to containment |
| Join North to the network again | The lab itself | The network team's work, which the lab does for them |  |  |
| Save the bookings that only North has | `mei` | Before anything at North is repaired, because the repair would delete them | Return in stages |  |
| Decide that these bookings count | `ines` | Whoever answers for the service decides, since customers hold a confirmation | Return in stages |  |
| Make North's databases copies of South's | `mei` | Only now, with the old data safe | Return in stages |  |
| Order the return | `mei-critical` | A planned move, with the traffic in stages | Order the move with two people |  |
| Approve the return | `ines-critical` | Two people again | Order the move with two people |  |
| Follow the return | `mei` | 5% of the traffic, 25%, and then all of it | Return in stages | Time to normal work |
| See the changes reach the vault again | `mei` | A takeover can end the log that the vault follows. Then no new copy arrives, and the service works as if nothing were wrong | Keep earlier copies in a vault | Proof |
| Count the front desk's bookings | The lab itself | Each number that North's front desk was given is there once, and no more | Stop writes at the old site, Return in stages | Proof |
| Find the booking made at South | `lea` | It came back with the service | Return in stages | Proof |
| Book once more | `lea` | The service takes bookings at North | Return in stages | Proof |

Possible outcomes of the response:

- No alert came. Look at the outside checks, and at the way their reports take
- Ask for help: this playbook doesn't fit. The other site isn't well either, so a move would help nobody. The fault may lie between our customers and both sites. Ask the service owner to open an incident
- Call the service owner. A step failed, so people decide what comes next
- North serves again, with every confirmed booking. Write the faults that the move showed into its record, with their fixes

## Test coverage

The last run was on 2027-01-01: 71 of 71 checks passed. Of the pattern's 16 steps, 7 are tested in full and 9 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Report the shared dependencies | in part | Power, a real name service and a clock at each site. In the lab both sites share one machine |
| Decide how each control fails | in full |  |
| Build the standby from code | in part | The firewall's own rules. The lab compares the rule that says who may call the service |
| Give each site sign-in and keys | in full |  |
| Copy data to the standby | in full |  |
| Keep earlier copies in a vault | in part | Another cloud account. The lab's store has administrators of its own |
| Release to one site at a time | in part | Settings, certificates, DNS and scans. The lab releases code |
| Check the standby every day | in full |  |
| Refuse load in a set order | in full |  |
| Report a failed site | in part | A pager and a phone network. The lab writes both messages to a file |
| Order the move with two people | in part | A hardware key, and a call back. The lab keeps each move key in a file |
| Stop writes at the old site | in full |  |
| Move traffic to the standby | in part | A cloud console. The lab blocks the administrators' zone from the old site |
| Look for signs of an attack | in part | The analyst's judgement |
| Return in stages | in full |  |
| Rehearse the move and the return | in part | Working hours and real customers |

## Notes

- Both sites run on one VM. The lab shows the order of a move, who decides, and what happens to the data. It doesn't show the loss of a building, a long distance between sites, or a clock that is wrong at one of them.
- `./lab cut north` drops every packet between North and the other zones. North's own programs go on running and reach each other, which is the harder case: a site that is lost to everybody else and doesn't know it.
- The lease lasts 20 seconds. A database that can't renew it stops taking writes within 15 seconds, so the old leader always stops before a new one starts. Keep that order if you change `ttl`, `loop_wait` or `retry_timeout` in `database/patroni.yml`.
- In its last seconds a site that was cut off still confirms bookings. Patroni's automatic repair (`pg_rewind`) would delete them when the site returns, so a move from a lost site turns the repair off until they are saved.
- A move key stands in for a hardware key. It works without the company's sign-in service, which may be down on the same day.
- A database that failed may have sent changes to the vault that no other database has. `pg_receivewal` then asks the new leader for the next ones for ever, and the copies stop. `copies.py` keeps that piece apart, goes on from the new leader, and raises an alert when no changes arrive for 45 seconds. A database that was copied afresh from the other site is missing the older pieces altogether. When it becomes the leader, `copies.py` begins again with a full copy and says from when on nothing was kept.
- Automatic repair needs two settings that are easy to miss: `local replication` in `pg_hba` and `use_unix_socket_repl` in Patroni. Without them the old leader starts again and never catches up. Its state then reads `running`, where a copy that follows reads `streaming`.
- A zone inside North takes over from the other by itself. To see it, run `docker kill osa-sp-074-db-north-a-1`, watch with `./lab as lea stay watch 40`, and start it again with `docker start osa-sp-074-db-north-a-1`.
