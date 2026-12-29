# OSA labs

Reference builds and tests for the patterns of [Open Security Architecture](https://www.opensecurityarchitecture.org). Each lab builds one pattern from code on a single Linux VM and runs the test that the pattern gives for each of its steps. All labs share one network, one set of personas and one set of services, so you can combine them into a larger environment.

| Use | What you do | Start with |
| --- | --- | --- |
| Validate a pattern | Run the test for each step, change a setting and see which checks fail | `./lab test` |
| Test detection and response | Run attacks, measure the time to detection, tune the rules and practise the response | `./lab detect`, with [the virtual SOC](soc/) |
| Run a CTF or an adversary simulation | Set a red team or a scripted attacker against your defenders. AI agents on either side are planned | `./lab play` and `./lab invite`, in [Scenarios](#scenarios) |

## Labs

<!-- labs -->

| Lab | Pattern | Steps tested | Checks passed | Last run | VM memory | Disk | Download |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [SP-008](labs/SP-008/) | [Public Web Server](https://www.opensecurityarchitecture.org/patterns/sp-008/) | 8 in full, 8 in part, of 16 | 80 of 80 | 2026-12-29 | 4 GB | 7 GB | 550 MB |
| [SP-010](labs/SP-010/) | [Identity Management](https://www.opensecurityarchitecture.org/patterns/sp-010/) | 9 in full, 6 in part, of 16 | 58 of 58 | 2026-12-29 | 4 GB | 7 GB | 650 MB |
| [SP-017](labs/SP-017/) | [Network Zones and Segmentation](https://www.opensecurityarchitecture.org/patterns/sp-017/) | 7 in full, 7 in part, of 16 | 52 of 52 | 2026-12-29 | 4 GB | 7 GB | 550 MB |
| [SP-028](labs/SP-028/) | [Secure DevOps Pipeline](https://www.opensecurityarchitecture.org/patterns/sp-028/) | 8 in full, 8 in part, of 16 | 52 of 52 | 2026-12-29 | 4 GB | 6 GB | 550 MB |
| [SP-031](labs/SP-031/) | [Security Monitoring and Response](https://www.opensecurityarchitecture.org/patterns/sp-031/) | 5 in full, 11 in part, of 16 | 55 of 55 | 2026-12-29 | 12 GB | 12 GB | 2.2 GB |
| [SP-037](labs/SP-037/) | [Privileged User Management](https://www.opensecurityarchitecture.org/patterns/sp-037/) | 4 in full, 12 in part, of 16 | 52 of 52 | 2026-12-29 | 4 GB | 6 GB | 350 MB |
| [SP-040](labs/SP-040/) | [Post-Quantum Cryptography and Quantum Readiness](https://www.opensecurityarchitecture.org/patterns/sp-040/) | 8 in full, 6 in part, of 16 | 34 of 34 | 2026-12-29 | 2 GB | 3 GB | 110 MB, and 200 MB more for Kit's workstation |
| [SP-057](labs/SP-057/) | [Workload Identity and Secrets](https://www.opensecurityarchitecture.org/patterns/sp-057/) | 7 in full, 6 in part, of 13 | 30 of 30 | 2026-12-29 | 4 GB | 5 GB | 350 MB |
| [SP-058](labs/SP-058/) | [Software Supply Chain](https://www.opensecurityarchitecture.org/patterns/sp-058/) | 8 in full, 4 in part, of 13 | 33 of 33 | 2026-12-29 | 4 GB | 6 GB | 550 MB |
| [SP-059](labs/SP-059/) | [Container Platform](https://www.opensecurityarchitecture.org/patterns/sp-059/) | 11 in full, 4 in part, of 15 | 37 of 37 | 2026-12-29 | 8 GB | 30 GB | 1.8 GB |
| [SP-071](labs/SP-071/) | [Critical Role Separation](https://www.opensecurityarchitecture.org/patterns/sp-071/) | 9 in full, 5 in part, of 16 | 36 of 36 | 2026-12-29 | 4 GB | 6 GB | 450 MB |

<!-- end -->

"In full" means that every part of the step's test ran against real software. "In part" means that some of it is outstanding, and the lab's README says what. `results.json` in each lab lists every check.

## Requirements

| | |
| --- | --- |
| Machine | A disposable VM, and an account on it with sudo. We test every lab this way |
| System | Ubuntu 24.04 LTS on x86-64 |
| Size | The table above lists the memory and disk for each lab. We test on 8 virtual CPUs and 16 GB of memory |
| Outbound | HTTPS to GitHub, `dl.k8s.io`, `istio.io`, the container registries, PyPI and Alpine's package mirror, for `install` and the first `up` |
| Inbound | SSH from your own machine. Keep every other port closed: the labs contain test keys and services with known weaknesses |

`./lab install` changes the VM itself in three ways: it installs `docker.io` and `docker-compose-v2` from Ubuntu's packages, adds your account to the `docker` group, and raises two inotify limits in `/etc/sysctl.d/90-osa-labs.conf`. Everything else a lab makes is in containers and in `~/.osa-labs`, and `./lab down` removes it.

## Quick start

```
./lab install SP-057   # tools and images, each checked against its pinned SHA-256
./lab up SP-057        # build, half a minute
./lab guide            # personas, entry points and exercises
./lab test             # every check, written to labs/SP-057/results.json
./lab down             # remove the lab and its keys. The downloads stay
```

`./lab help` lists every command. These add tools to a lab:

| Command | Adds | Download |
| --- | --- | --- |
| `./lab up SP-059 --with soc` | [The virtual SOC](soc/): Wazuh with our detection rules, and attacks to run with `./lab detect`. Needs 5 GB of memory more | 1.5 GB |
| `./lab kali` | A Kali Linux workstation in the Outside zone, with a dozen of its tools and no way to the internet or the VM | 200 MB |
| `./lab kali --at users` | The same workstation as an unknown machine in another zone: `users`, `dmz`, `build` or any other that is up | |
| `./lab kali --desktop` | The same workstation with a desktop and Firefox, over VNC on a Unix socket that only your SSH account can open | 175 MB |

## Combine labs

`./lab up` takes any number of labs:

```
./lab install SP-058 SP-059
./lab up SP-058 SP-059     # starts SP-057, SP-058 and SP-059, in that order
./lab test                 # for each lab its own checks, then those of its pairs
./lab test SP-058          # the checks of one lab
IN=SP-058 ./lab as ravi    # select the lab when a persona has a desk in several. For all of a lab's exercises: export IN=SP-058
```

`up` resolves the set in four steps. The order in which you name the labs makes no difference:

1. It sorts them by number, and puts the labs that `uses.txt` names in front of the lab that requires them.
2. It creates the zones that the set needs, and loads one nftables ruleset: the sum of every `connections.json` in the set. A connection that no lab lists is dropped. An entry with a `host` opens the way for that machine alone.
3. It starts the labs of containers, then the one that builds a cluster. Each has fixed addresses, so a lab finds another by name.
4. Where a lab has a folder `with/<other>` and the other is in the set, it applies that folder's configuration and connections as well.

Run `up` again to repair a lab, or with another lab's name to add it to the ones that are running. Two cases need `./lab down` first:

- A cluster joins its neighbours while it's built, so name SP-059 and SP-057 together.
- With SP-071 up, only its workflow may change the rules of the key service, so add it last or name everything at once.

### Memory

"VM memory" in the first table is the size of a VM for that lab alone. On 28 December 2026 each lab's checks used at most about half of it. Those figures aren't additive, because each includes Ubuntu and the labs that it requires. To size a VM for several labs, add up the "Adds" column below: Ubuntu's row, each lab that you start, and each lab that those require, counted once. Leave headroom for the checks and the desks. We test on 16 GB.

<!-- memory -->

|  | Adds | Alone on a VM | Peak, during its checks |
| --- | --- | --- | --- |
| Ubuntu and Docker | 0.9 GB |  |  |
| [SP-008](labs/SP-008/) | 0.2 GB | 1.4 GB, with SP-057 and SP-058 | 1.7 GB |
| [SP-010](labs/SP-010/) | 1.0 GB | 1.8 GB, with SP-057 | 2.0 GB |
| [SP-017](labs/SP-017/) | 0.2 GB | 1.5 GB, with SP-057 and SP-058 | 1.9 GB |
| [SP-028](labs/SP-028/) | 0.1 GB | 1.4 GB, with SP-057 and SP-058 | 1.6 GB |
| [SP-031](labs/SP-031/) | 0.3 GB | 5.7 GB, with SP-057, SP-058 and the virtual SOC | 6.1 GB |
| [SP-037](labs/SP-037/) | 0.1 GB | 1.1 GB, with SP-057 | 1.2 GB |
| [SP-040](labs/SP-040/) | 0.1 GB | 0.9 GB | 1.0 GB |
| [SP-057](labs/SP-057/) | 0.2 GB | 1.0 GB | 1.1 GB |
| [SP-058](labs/SP-058/) | 0.3 GB | 1.3 GB, with SP-057 | 1.7 GB |
| [SP-059](labs/SP-059/) | 3.0 GB | 3.7 GB | 4.0 GB |
| [SP-071](labs/SP-071/) | 0.2 GB | 1.2 GB, with SP-057 | 1.3 GB |
| [The virtual SOC](soc/) | 4.4 GB |  |  |
| Everything at once | 10.7 GB |  |  |

The first two columns were measured with the labs idle. Measured on 2026-12-29, on a VM with 16 GB of memory.

<!-- end -->

### Which labs work together

Read from the row to the column: SP-058 requires SP-057.

| Symbol | Meaning |
| :-: | --- |
| ● | The row's lab requires the column's lab, and `up` starts it automatically |
| ○ | The column's lab requires the row's lab |
| +9 | Optional integration. Each lab runs alone. Together, one uses the other's service, and that many additional checks cover the integration |
| · | Independent, and tested side by side: both passed all their checks in a run that `together.json` records |
| ? | Independent, and not yet tested side by side. Their addresses are checked for conflicts. `./lab test` with both up records the run |
| ✕ | Both build a Kubernetes cluster, and a VM holds one |

<!-- together -->

|  | SP-008 | SP-010 | SP-017 | SP-028 | SP-031 | SP-037 | SP-040 | SP-057 | SP-058 | SP-059 | SP-071 |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| [SP-008](labs/SP-008/) |  | · | · | · | · | · | · | ● | ● | · | · |
| [SP-010](labs/SP-010/) | · |  | · | · | · | · | · | ● | · | · | · |
| [SP-017](labs/SP-017/) | · | · |  | · | · | +6 | · | ● | ● | · | · |
| [SP-028](labs/SP-028/) | · | · | · |  | · | · | · | ● | ● | · | · |
| [SP-031](labs/SP-031/) | · | · | · | · |  | · | · | ● | ● | · | · |
| [SP-037](labs/SP-037/) | · | · | +6 | · | · |  | · | ● | · | · | · |
| [SP-040](labs/SP-040/) | · | · | · | · | · | · |  | · | · | · | · |
| [SP-057](labs/SP-057/) | ○ | ○ | ○ | ○ | ○ | ○ | · |  | ○ | +9 | ○ |
| [SP-058](labs/SP-058/) | ○ | · | ○ | ○ | ○ | · | · | ● |  | · | · |
| [SP-059](labs/SP-059/) | · | · | · | · | · | · | · | +9 | · |  | · |
| [SP-071](labs/SP-071/) | · | · | · | · | · | · | · | ● | · | · |  |

### Interfaces between labs

| Lab | With | How | Interface | Purpose |
| --- | --- | --- | --- | --- |
| [SP-008](labs/SP-008/) | SP-057 | requires | SPIFFE identities for `shopfront`, `deployer` | The key service hands out the website's database accounts and keeps the secret behind its sessions. SPIRE issues the identities of the website and the deployer |
| [SP-008](labs/SP-008/) | SP-058 | requires | `code.osa.test:8444` | The code server, the clean build machine and the signer make each release of the website, and the deployer checks the signature before it goes live |
| [SP-010](labs/SP-010/) | SP-057 | requires | SPIFFE identities for `people`, `hr`, `leave`, `expenses` | SPIRE issues the identities of the people service and the applications, which sign in to each other with them. The lab's certificate authority signs the certificates of the sign-in service |
| [SP-017](labs/SP-017/) | SP-057 | requires | SPIFFE identities for `policy`, `zone-firewall`, `flow-records`, `ledger`, `ledger-db-guard` | SPIRE issues the identities of the policy manager, the firewall's program, the records and the ledger. The lab's certificate authority signs the certificates of the servers and the people |
| [SP-017](labs/SP-017/) | SP-058 | requires | `code.osa.test:8443` | The code server keeps the network's rules: a rule goes live from the main branch, after a check and a second person's approval |
| [SP-017](labs/SP-017/) | SP-037 | extends, 6 of 6 checks pass | `ledger.osa.test:22` | SP-037's broker becomes the one way to a server's administration port. SP-017's rule for that port names the broker, so the firewall turns away an administrator's own computer and every other machine in the administration zone. |
| [SP-028](labs/SP-028/) | SP-057 | requires | `keys.osa.test:8200`, SPIFFE identities for `gate`, `tokens`, `production`, `archive` | OpenBao's transit engine signs the statement that each job gets from the token service. SPIRE issues the identities of the lab's services |
| [SP-028](labs/SP-028/) | SP-058 | requires | `code.osa.test:8444` | Its Gitea holds the code of the pipeline and runs the jobs. Its signer signs the releases, and its package registry holds them |
| [SP-031](labs/SP-031/) | SP-057 | requires | SPIFFE identities for `laptop-2`, `billing`, `arrivals`, `console`, `automation`, `isolation`, `rules-pipeline`, `cases`, `platform-watch` | SPIRE issues the identities of the platform's programs. The lab's certificate authority signs the certificates of the log agents, the collector and the archive |
| [SP-031](labs/SP-031/) | SP-058 | requires | `code.osa.test:8443` | The code server keeps the detection rules: a rule goes live from the main branch, after a test and a second person's approval |
| [SP-037](labs/SP-037/) | SP-057 | requires | `keys.osa.test:8200`, SPIFFE identities for `access`, `broker`, `recordings` | OpenBao signs an SSH certificate for each session, in a namespace of its own with one signing key per tier. SPIRE issues the identities of the request service, the broker and the recording store |
| [SP-058](labs/SP-058/) | SP-057 | requires | `keys.osa.test:8200`, SPIFFE identities for `intake`, `release-signer`, `till` | OpenBao's transit engine signs each release with a key that never leaves it. SPIRE issues the identities of the intake, the signer and the till |
| [SP-059](labs/SP-059/) | SP-057 | extends, 9 of 9 checks pass | `keys.osa.test:8200` | The key that encrypts the cluster's database is then wrapped by SP-057's key service, and never stands on the cluster's own machine. The machine signs in to the key service with a certificate, whose key the lab keeps in a file. In production, keep that key in the machine's TPM. |
| [SP-071](labs/SP-071/) | SP-057 | requires | `keys.osa.test:8200`, SPIFFE identities for `critical-actions`, `oversight` | The gate stands in front of SP-057's OpenBao: its rules, roles and leases change through one approved workflow. SPIRE issues the identities of that workflow and of the oversight zone |

<!-- end -->

`./lab readme` derives these tables from `uses.txt`, `with/`, `together.json`, `memory.json`, `connections.json`, `workloads.json`, the Compose files and the endpoints that each lab's code calls. It stops, and the check on GitHub fails, when a lab calls a service that its `uses.txt` leaves out, names a lab that it never calls, or claims an address that belongs to another lab.

## The lab network

Every machine and service has a name under `osa.test`, such as `shop.osa.test`. `.test` is [reserved for testing](https://www.rfc-editor.org/rfc/rfc6761#section-6.2), so these names exist in the lab alone.

The zones come from [SP-016 DMZ Module](https://www.opensecurityarchitecture.org/patterns/sp-016/), [SP-017 Network Zones and Segmentation](https://www.opensecurityarchitecture.org/patterns/sp-017/) and [SP-026 PCI Full Environment](https://www.opensecurityarchitecture.org/patterns/sp-026/). Each is a Docker network named `osa-<zone>`, and the third octet says which.

| Zone | Subnet | Contents |
| --- | --- | --- |
| Outside | 203.0.113.0/24 | Customers, partners and attackers |
| DMZ | 10.77.10.0/24 | Web servers, web application firewall, mail gateway |
| Applications | 10.77.20.0/24 | Business services and jobs |
| Data | 10.77.30.0/24 | Databases, and the services in front of them |
| Shared services | 10.77.40.0/24 | Keys, identities, sign-in, code |
| Administration | 10.77.50.0/24 | Administrators' workstations and the management services |
| Security | 10.77.60.0/24 | Log collection, monitoring and response |
| Users | 10.77.70.0/24 | Staff computers |
| Card systems | 10.77.80.0/24 | Systems that store or process card data |
| Recovery | 10.77.90.0/24 | Backups and the log archive |
| Build machines | 10.77.100.0/24 | Build runners, which execute third-party code |
| Old systems | 10.77.110.0/24 | Legacy systems that can't be updated, reachable through their gateway only |

The container `osa-firewall` has `.1` in every zone and routes between them, with a default policy of drop. Replies to an accepted connection pass. ICMP echo follows the same list between server zones, and is dropped from Outside and Users. No zone has a route to the internet or to the VM. Traffic inside a zone doesn't cross the firewall. `./lab network` prints each accepted connection with its packet count.

Each zone has an IPv6 network as well, `fd77:0:0:<octet>::/64`, and each machine the same last number in both. The labs open their connections over IPv4, and every other packet is dropped over both.

`./lab reach` verifies the network. It puts an unknown machine in each zone, tries every port that something listens on and 19 usual ones, over IPv4 and IPv6, and compares the answers with the `connections.json` files. An open path that no file lists is a finding, and so is a listed connection that is dropped.

[SP-017's lab](labs/SP-017/) puts a policy manager in charge of its own eight machines. Their rules are text in a repository, each with an owner, a reason and an end date. While that lab is up, machines in the Users zone reach the firewall and none of their neighbours, as on a switch with protected ports.

`LAB_NET=10.99 ./lab up SP-057` moves 10.77.0.0/16 if it conflicts with one of your own networks. SP-059's pods and services have networks of their own, 10.78.0.0/16 and 10.79.0.0/16, behind the worker node.

### Names and addresses

Every lab uses the same `/etc/hosts`, written from `base/names.txt`.

<!-- names -->

| Address | Name | Lab | Service |
| --- | --- | --- | --- |
| `203.0.113.30` | `public.osa.test` | SP-058 | A package registry on the internet, with good and bad packages (nginx) |
| `203.0.113.40` | `partner.osa.test` | SP-010 | The firm of accountants, a partner with a sign-in service of its own |
| `203.0.113.50` | `login.labs.test` | SP-010 | Kit's copy of the sign-in page, on an address that looks like ours |
| `10.77.10.10` | `shop.osa.test` | SP-059 | Istio's entrance to the cluster |
| `10.77.10.20` | `intake.osa.test` | SP-058 | The way in for packages: checksum, scan and approval |
| `10.77.10.30` | `www.osa.test` | SP-040 | The public site (nginx) |
| `10.77.10.31` | `payments.osa.test` | SP-040 | An interface for partners, with post-quantum key exchange only (nginx) |
| `10.77.10.50` | `store.osa.test` | SP-008 | The edge of the shop's website: TLS and a limit for each client (nginx) |
| `10.77.10.40` | `login.osa.test` | SP-010 | Keycloak behind nginx: the pages where people sign in, and on port 8444 its administration |
| `10.77.40.10` | `keys.osa.test` | SP-057 | OpenBao: key-value, transit, database and SSH engines, with sign-in by client certificate |
| `10.77.40.20` | `identity.osa.test` | SP-057 | SPIRE server and agent: X.509 identities for workloads |
| `10.77.40.30` | `critical.osa.test` | SP-071 | Gitea, where a critical action is asked for and approved |
| `10.77.40.31` | `critical-workflow.osa.test` | SP-071 | The program that carries out an approved critical action, and writes it down first |
| `10.77.40.40` | `code.osa.test` | SP-058 | Gitea: repositories, runners, and the package registry for releases |
| `10.77.40.50` | `directory.osa.test` | SP-037 | A tier 0 system, reached over SSH |
| `10.77.40.60` | `access.osa.test` | SP-037 | The service that takes requests for access |
| `10.77.40.70` | `tokens.osa.test` | SP-028 | The token service: a build job's statement for a credential that lasts minutes |
| `10.77.40.81` | `sign-in-server.osa.test` | SP-010 | Keycloak itself, which only the door in front of it calls |
| `10.77.40.90` | `people.osa.test` | SP-010 | The people service: accounts, roles, approvals and reviews |
| `10.77.40.100` | `cases.osa.test` | SP-031 | The case system, where an incident begins |
| `10.77.40.110` | `updates.osa.test` | SP-017 | The update server, with signed packages |
| `10.77.50.40` | `broker.osa.test` | SP-037 | OpenSSH: the jump host that records each session |
| `10.77.50.60` | `emergency.osa.test` | SP-037 | The workstation beside the safe, for emergency accounts |
| `10.77.50.70` | `platform-watch.osa.test` | SP-031 | The program that watches the monitoring itself |
| `10.77.50.80` | `policy.osa.test` | SP-017 | The policy manager: checks and signs the rules of the zones |
| `10.77.50.1` | `zone-firewall.osa.test` | SP-017 | The program on the firewall that loads the approved rules |
| `10.77.30.10` | `db.osa.test` | SP-057 | PostgreSQL: the records |
| `10.77.30.20` | `records.osa.test` | SP-057 | The records service, over mutual TLS |
| `10.77.30.30` | `ledger-db.osa.test` | SP-017 | PostgreSQL: the ledger, behind a firewall of its own |
| `10.77.30.40` | `store-db.osa.test` | SP-008 | PostgreSQL: the website's customers and orders |
| `10.77.30.41` | `pictures.osa.test` | SP-008 | The pictures that customers send, apart from the website |
| `10.77.30.31` | `reports.osa.test` | SP-017 | The ledger database's neighbour, which makes the monthly reports |
| `10.77.20.10` | `cluster.osa.test` | SP-059 | The control plane of SP-059's cluster, with its API |
| `10.77.20.20` | `orders.osa.test` | SP-057 | The orders service, over mutual TLS |
| `10.77.20.30` | `till.osa.test` | SP-058 | The till, which verifies a release before it runs it |
| `10.77.20.40` | `gateway.osa.test` | SP-040 | TLS in front of the old controller (nginx) |
| `10.77.20.50` | `server-1.osa.test` | SP-037 | A tier 1 system, reached over SSH |
| `10.77.20.60` | `production.osa.test` | SP-028 | Production, which runs what the pipeline deployed |
| `10.77.20.70` | `hr.osa.test` | SP-010 | The HR system, the source of every employee account |
| `10.77.20.80` | `leave.osa.test` | SP-010 | The leave system |
| `10.77.20.90` | `expenses.osa.test` | SP-010 | The expense claims |
| `10.77.20.100` | `billing.osa.test` | SP-031 | A server that the company can't do without, reached over SSH |
| `10.77.20.110` | `ledger.osa.test` | SP-017 | The ledger that people open from their desks |
| `10.77.20.120` | `shopfront.osa.test` | SP-008 | The shop's website, which answers the edge alone |
| `10.77.20.121` | `deployer.osa.test` | SP-008 | The program that checks a release and puts it live |
| `10.77.70.50` | `laptop-1.osa.test` | SP-037 | A tier 2 system, reached over SSH |
| `10.77.70.51` | `laptop-2.osa.test` | SP-031 | Ana's laptop. Administrators reach it over SSH |
| `10.77.70.60` | `desktop-1.osa.test` | SP-017 | An office computer |
| `10.77.70.61` | `desktop-2.osa.test` | SP-017 | Another office computer |
| `10.77.110.10` | `controller.osa.test` | SP-040 | An old controller that speaks RSA only |
| `10.77.110.60` | `test-2.osa.test` | SP-017 | A test machine, with no passwords on it |
| `10.77.100.60` | `test-1.osa.test` | SP-017 | A test machine, with no passwords on it |
| `10.77.60.1` | `isolation.osa.test` | SP-031 | The isolation controls, on the firewall itself |
| `10.77.60.10` | `collector.osa.test` | SP-031 | Fluent Bit: every record comes in here |
| `10.77.60.11` | `arrivals.osa.test` | SP-031 | The program that counts what each source sends |
| `10.77.60.12` | `console.osa.test` | SP-031 | The alert queue |
| `10.77.60.13` | `automation.osa.test` | SP-031 | The program that adds facts to an alert and orders an isolation |
| `10.77.60.14` | `rules-pipeline.osa.test` | SP-031 | The program that tests each rule and puts it live |
| `10.77.60.20` | `oversight.osa.test` | SP-071 | The program that compares rights with what was approved |
| `10.77.60.40` | `recordings.osa.test` | SP-037 | The store for session recordings |
| `10.77.60.50` | `identity-watch.osa.test` | SP-010 | The program that reads the sign-in records and raises alerts |
| `10.77.60.60` | `flow-records.osa.test` | SP-017 | The records of the traffic between zones |
| `10.77.60.70` | `site-events.osa.test` | SP-008 | What the website reports, and its alerts |
| `10.77.90.10` | `archive.osa.test` | SP-031 | Versity S3 Gateway: the copy of the logs that nobody can delete |
| `10.77.90.20` | `backup.osa.test` | SP-008 | The copies of the website's database |

<!-- end -->

## Scenarios

A scenario is an attack and its defence on one lab. Each side is a playbook in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the OASIS standard for security playbooks: steps with a command, a desk, and what comes next when the command works and when it fails. So the end that a playbook reaches is the result of the round.

```
./lab up SP-059 --with soc
./lab play                                 # the scenarios of the labs that are up
./lab play stolen-key                      # both sides at once
./lab play stolen-key attack               # the attack runs, and you defend
./lab play stolen-key defence --by-hand    # that side's steps, for a person or an AI agent to take
```

| | |
| --- | --- |
| `scenarios/<name>/attack.json`, `defence.json` | The two playbooks. Each step names its ATT&CK technique, the Sigma rule that should find it, or the pattern's step that it tries |
| `scenarios/<name>/attack-flow.json` | The attack in [Attack Flow](https://center-for-threat-informed-defense.github.io/attack-flow/), which `./lab readme` makes from `attack.json` |
| `scenarios/<name>/stage.sh` | Sets the lab up for a round |
| `~/.osa-labs/evidence/plays.jsonl` | Every step of every round, with its time and its exit code. What each command printed is in `plays/` beside it |

A step goes the same way as the words of an invited player, below, with the same limits.

`./lab play stolen-key defence --soarca <address>` prints the playbook for [SOARCA](https://github.com/COSSAS/SOARCA), an open-source runner. It signs in over SSH at each desk, with a key that you invite: put the private keys in SOARCA's key folder as `omar`, `mei` and `lea`. SOARCA 1.2.0 ends a run at the first step that fails, so give it the defence, and let `./lab play stolen-key attack` play the other side. We ran it that way on 28 December 2026, and all eight steps passed.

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

## How the tests work

A result is published after two runs, each from nothing: build, test, destroy, build again from the code, test again. Every check has to pass in both.

- A check carries the name of the pattern's step that it tries.
- A check that expects a refusal has a control: the same request from a caller who may make it. If the control fails, so does the check.
- A refusal counts when the far end or the firewall gave it. A tool that didn't start is a failure.
- A step that the lab can show only in part says in `results.json` what waits.

## Files

| Path | Holds |
| --- | --- |
| `lab` | The command, in bash and Python 3 as Ubuntu ships them |
| `base/` | The network, the desks, the cluster, and the pinned downloads: `images.txt` by digest, `downloads.txt` by SHA-256 |
| `services/` | What several labs share: the key service (OpenBao) and the identity service (SPIRE) |
| `soc/` | The virtual SOC, which plugs into a lab |
| `labs/SP-NNN/` | One lab: `up.sh`, `compose.yaml` or the cluster's manifests, its programs, and `tests.py` |
| `labs/SP-NNN/uses.txt` | The labs that it requires, one a line, with what it takes from each |
| `labs/SP-NNN/connections.json` | The connections that it opens, each with a reason |
| `labs/SP-NNN/workloads.json` | The programs that get an identity, each with an owner and a purpose |
| `labs/SP-NNN/with/SP-MMM/` | What the two add to each other, and the checks for it |
| `labs/SP-NNN/scenarios/` | An attack and its defence, as playbooks |
| `labs/SP-NNN/about.json`, `guide.json` | What it builds and requires, and its personas, entry points and exercises |
| `labs/SP-NNN/results.json` | The last run: date, versions and every check |
| `together.json` | Runs in which several labs passed all their checks side by side |
| `memory.json` | What each lab has in memory, alone and beside the others. `base/alone.sh` and `python3 base/guide.py memory` measure it on a VM |
| `people.json` | The personas that all labs share |
| `parts.json` | For each kind of part in the patterns: the real software that a lab runs for it, a stand-in, or an exercise for people. `python3 coverage.py <path to osa-data>` counts how much of each pattern that covers |

`./lab readme` writes each lab's README, and the tables on this page, from these files. A check on GitHub fails when one is out of step.

[Pattern Labs](https://www.opensecurityarchitecture.org/foundations/pattern-labs/) explains how to read the results and how we make a lab.

## Licence

The code is under [Apache 2.0](LICENSE). The patterns are under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The software that a lab downloads, such as Kubernetes, Wazuh and Kali Linux, keeps its own licence and its own trademarks.
