<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-074 High Availability and Disaster Recovery

A booking service at two sites: two zones at North that take over from each other by themselves, a standby at South that two people have to order into use, and a third place that votes and directs the traffic. Each site has its own keys, its own sign-in and its own copy of the bookings.

It builds [SP-074 High Availability and Disaster Recovery](https://www.opensecurityarchitecture.org/patterns/sp-074/) with PostgreSQL, Patroni, etcd, HAProxy, OpenBao, Versity S3 Gateway and nftables.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 6 GB of free disk. The first run downloads about 600 MB.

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
| Lea | Customer | `./lab as lea` | Book a stay, pay for it, and watch the page during a move |
| Mei | Platform Engineer | `./lab as mei` | Run both sites: release a version, run the daily check, save and repair the old site's data, and restore a table. This everyday account can't order a move |
| Ines | Service Owner | `./lab as ines` | Answer for the service: read its state, and decide whether saved bookings count |
| Mei, critical account | Critical Administrator | `./lab as mei-critical` | Order a move or approve one, with a move key |
| Ines, critical account | Critical System Owner | `./lab as ines-critical` | Order a move or approve one, as the second person |
| Omar | Security Operations | `./lab as omar` | Read the alerts, the state and the record of every move |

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

## Network connections

The lab uses the zones of [the lab network](../../README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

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

## Test coverage

The last run was on 2026-12-29: 67 of 67 checks passed.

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
- A database that failed may have sent changes to the vault that no other database has. `pg_receivewal` then asks the new leader for the next ones for ever, and the copies stop. `copies.py` keeps that piece apart, goes on from the new leader, and raises an alert when no changes arrive for 45 seconds.
- Automatic repair needs two settings that are easy to miss: `local replication` in `pg_hba` and `use_unix_socket_repl` in Patroni. Without them the old leader starts again and never catches up. Its state then reads `running`, where a copy that follows reads `streaming`.
- A zone inside North takes over from the other by itself. To see it, run `docker kill osa-sp-074-db-north-a-1`, watch with `./lab as lea stay watch 40`, and start it again with `docker start osa-sp-074-db-north-a-1`.
