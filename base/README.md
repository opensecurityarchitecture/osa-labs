# How the labs fit together

The network, the box around it, and what to know when you run several labs on one VM.

## Combine labs

`./lab up` takes any number of labs, in any order:

```
./lab up SP-058 SP-059     # starts SP-057, SP-058 and SP-059, in that order
./lab test                 # for each lab its own checks, then those of its pairs
./lab test SP-058          # the checks of one lab
IN=SP-058 ./lab as ravi    # choose the lab when a persona has a desk in several
```

1. It sorts the labs by number, and puts the labs that `uses.txt` names in front of the lab that requires them.
2. It creates the zones that the set needs, and loads one nftables ruleset: the sum of every `connections.json` in the set. A connection that no lab lists is dropped. An entry with a `host` opens the way for that machine alone.
3. It starts the labs of containers, then the one that builds a cluster.
4. Where a lab has a folder `with/<other>` and the other is in the set, it applies that folder's configuration and connections as well.

Run `up` again to repair a lab, or with another lab's name to add it. Two cases need `./lab down` first:

- A cluster joins its neighbours while it's built, so name SP-059 and SP-057 together.
- With SP-071 up, only its workflow may change the rules of the key service, so add it last or name everything at once.

### Which labs work together

Read from the row to the column: SP-058 requires SP-057. Each lab's README lists what it takes from another, with the interface and the reason.

| Symbol | Meaning |
| :-: | --- |
| ● | The row's lab requires the column's lab, and `up` starts it automatically |
| ○ | The column's lab requires the row's lab |
| +9 | Optional integration. Each lab runs alone. Together, one uses the other's service, and that many additional checks cover the integration |
| · | Independent, and tested side by side: both passed all their checks in a run that `together.json` records |
| ? | Independent, and not yet tested side by side. Their addresses are checked for conflicts. `./lab test` with both up records the run |
| ✕ | Both build a Kubernetes cluster, and a VM holds one |

<!-- together -->

|  | SP-008 | SP-010 | SP-016 | SP-017 | SP-026 | SP-028 | SP-029 | SP-030 | SP-031 | SP-032 | SP-036 | SP-037 | SP-038 | SP-040 | SP-047 | SP-049 | SP-056 | SP-057 | SP-058 | SP-059 | SP-062 | SP-071 | SP-074 |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| [SP-008](../labs/SP-008/) |  | · | · | · | ○ | · | · | · | · | · | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-010](../labs/SP-010/) | · |  | · | · | · | · | · | ○ | · | ○ | · | · | · | · | · | · | ○ | ● | · | · | ? | · | · |
| [SP-016](../labs/SP-016/) | · | · |  | ● | · | · | · | · | · | · | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-017](../labs/SP-017/) | · | · | ○ |  | · | · | · | · | · | · | · | +6 | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-026](../labs/SP-026/) | ● | · | · | · |  | · | · | · | · | · | · | · | · | · | · | · | · | ● | · | · | ? | · | · |
| [SP-028](../labs/SP-028/) | · | · | · | · | · |  | · | · | · | · | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-029](../labs/SP-029/) | · | · | · | · | · | · |  | · | · | ● | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-030](../labs/SP-030/) | · | ● | · | · | · | · | · |  | · | ● | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-031](../labs/SP-031/) | · | · | · | · | · | · | · | · |  | · | · | · | · | · | · | ○ | · | ● | ● | · | ? | · | · |
| [SP-032](../labs/SP-032/) | · | ● | · | · | · | · | ○ | ○ | · |  | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-036](../labs/SP-036/) | · | · | · | · | · | · | · | · | · | · |  | · | · | · | · | · | · | · | · | · | ? | · | · |
| [SP-037](../labs/SP-037/) | · | · | · | +6 | · | · | · | · | · | · | · |  | · | · | · | · | · | ● | · | · | ? | · | · |
| [SP-038](../labs/SP-038/) | · | · | · | · | · | · | · | · | · | · | · | · |  | · | · | · | · | ● | · | · | ? | · | · |
| [SP-040](../labs/SP-040/) | · | · | · | · | · | · | · | · | · | · | · | · | · |  | · | · | · | · | · | · | ? | · | · |
| [SP-047](../labs/SP-047/) | · | · | · | · | · | · | · | · | · | · | · | · | · | · |  | · | · | · | · | · | ? | · | · |
| [SP-049](../labs/SP-049/) | · | · | · | · | · | · | · | · | ● | · | · | · | · | · | · |  | · | ● | · | · | ? | · | · |
| [SP-056](../labs/SP-056/) | · | ● | · | · | · | · | · | · | · | · | · | · | · | · | · | · |  | · | · | · | ? | · | · |
| [SP-057](../labs/SP-057/) | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | · | ○ | ○ | · | · | ○ | · |  | ○ | +9 | ? | ○ | · |
| [SP-058](../labs/SP-058/) | ○ | · | ○ | ○ | · | ○ | ○ | ○ | ○ | ○ | · | · | · | · | · | · | · | ● |  | · | ? | · | · |
| [SP-059](../labs/SP-059/) | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | +9 | · |  | ? | · | · |
| [SP-062](../labs/SP-062/) | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? |  | ? | ? |
| [SP-071](../labs/SP-071/) | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | ● | · | · | ? |  | · |
| [SP-074](../labs/SP-074/) | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | ? | · |  |

<!-- end -->

### Memory

To size a VM for several labs, add up the "Adds" column: Ubuntu's row, each lab that you start, and each lab that those require, counted once. Leave headroom for the checks and the desks.

<!-- memory -->

|  | Adds | Alone on a VM | Peak, during its checks |
| --- | --- | --- | --- |
| Ubuntu and Docker | 0.9 GB |  |  |
| [SP-008](../labs/SP-008/) | 0.1 GB | 1.4 GB, with SP-057 and SP-058 | 1.7 GB |
| [SP-010](../labs/SP-010/) | 0.9 GB | 1.7 GB, with SP-057 | 1.9 GB |
| [SP-016](../labs/SP-016/) | 0.3 GB | 1.6 GB, with SP-017, SP-057 and SP-058 | 2.2 GB |
| [SP-017](../labs/SP-017/) | 0.2 GB | 1.5 GB, with SP-057 and SP-058 | 1.9 GB |
| [SP-026](../labs/SP-026/) | 0.2 GB | 1.6 GB, with SP-008, SP-057 and SP-058 | 2.1 GB |
| [SP-028](../labs/SP-028/) | 0.1 GB | 1.4 GB, with SP-057 and SP-058 | 1.8 GB |
| [SP-029](../labs/SP-029/) | 0.2 GB | 2.4 GB, with SP-010, SP-032, SP-057 and SP-058 | 2.9 GB |
| [SP-030](../labs/SP-030/) | 0.2 GB | 2.4 GB, with SP-010, SP-032, SP-057 and SP-058 | 2.7 GB |
| [SP-031](../labs/SP-031/) | 0.3 GB | 5.5 GB, with SP-057, SP-058 and the virtual SOC | 5.9 GB |
| [SP-032](../labs/SP-032/) | 0.1 GB | 2.2 GB, with SP-010, SP-057 and SP-058 | 2.6 GB |
| [SP-036](../labs/SP-036/) | 0.3 GB | 1.1 GB | 1.2 GB |
| [SP-037](../labs/SP-037/) | 0.1 GB | 1.1 GB, with SP-057 | 1.2 GB |
| [SP-038](../labs/SP-038/) | 0.4 GB | 1.4 GB, with SP-057 | 1.5 GB |
| [SP-040](../labs/SP-040/) | 0.0 GB | 0.9 GB | 1.0 GB |
| [SP-047](../labs/SP-047/) | 0.3 GB | 1.1 GB | 1.3 GB |
| [SP-049](../labs/SP-049/) | 0.1 GB | 8.2 GB, with SP-031, SP-057, SP-058 and the virtual SOC | 8.7 GB |
| [SP-056](../labs/SP-056/) | 0.2 GB | 2.0 GB, with SP-010 and SP-057 | 2.8 GB |
| [SP-057](../labs/SP-057/) | 0.2 GB | 1.0 GB | 1.1 GB |
| [SP-058](../labs/SP-058/) | 0.2 GB | 1.3 GB, with SP-057 | 1.7 GB |
| [SP-059](../labs/SP-059/) | 2.7 GB | 3.7 GB | 4.0 GB |
| [SP-062](../labs/SP-062/) | 0.1 GB | 0.9 GB | 1.0 GB |
| [SP-071](../labs/SP-071/) | 0.2 GB | 1.2 GB, with SP-057 | 1.3 GB |
| [SP-074](../labs/SP-074/) | 0.9 GB | 1.5 GB | 1.7 GB |
| [The virtual SOC](../soc/) | 4.4 GB |  |  |
| Everything at once | 13.4 GB |  |  |

The first two columns were measured with the labs idle. Measured on 2026-12-31, on a VM with 16 GB of memory.

<!-- end -->

`./lab readme` writes these tables. It stops, and the check on GitHub fails, when a lab calls a service that its `uses.txt` leaves out, names a lab that it never calls, or claims an address that belongs to another lab.

## The lab network

Every machine and service has a name under `osa.test`, such as `shop.osa.test`. `.test` is [reserved for testing](https://www.rfc-editor.org/rfc/rfc6761#section-6.2), so these names exist in the lab alone. Every lab uses the same `/etc/hosts`, written from [`names.txt`](names.txt), and each lab's README lists its own names.

The zones come from [SP-016 DMZ Module](https://www.opensecurityarchitecture.org/patterns/sp-016/), [SP-017 Network Zones and Segmentation](https://www.opensecurityarchitecture.org/patterns/sp-017/) and [SP-026 PCI Full Environment](https://www.opensecurityarchitecture.org/patterns/sp-026/). Each is a Docker network named `osa-<zone>`.

| Zone | Subnet | Contents |
| --- | --- | --- |
| Outside | 203.0.113.0/24 | The external network: customers, partners and attackers |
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
| Site North | 10.77.130.0/24 | The live site of SP-074's booking service: its databases, keys and sign-in |
| Site South | 10.77.140.0/24 | The standby site, with the same parts |
| Third place | 10.77.150.0/24 | The third vote, failover control and the load balancer in front of both sites |
| Production's backup | 10.77.160.0/24 | The backup server of production, with its repository |
| Clean room | 10.77.170.0/24 | Empty servers and the pipeline that rebuilds services on them. Closed until a service is released |
| AI workspace | 10.77.180.0/24 | The AI service and its register. The model itself has no network. One way leads out, to the approved vendor |
| Response team | 10.77.190.0/24 | The response team's own sign-in, cases, messages and evidence. The company's zones reach one door there, which takes alerts and reports |
| Agents | 10.77.200.0/24 | Four empty sandboxes for AI agents. One way leads out, to the tool gateway |

The container `osa-firewall` has `.1` in every zone and routes between them, with a default policy of drop. Replies to an accepted connection pass. ICMP echo follows the same list between server zones, and is dropped from Outside and Users. No zone has a route to the internet or to the VM ([The box](#the-box)). Traffic inside a zone doesn't cross the firewall. `./lab network` prints each accepted connection with its packet count.

Each zone has an IPv6 network as well, `fd77:0:0:<octet>::/64`, and each machine the same last number in both. The labs open their connections over IPv4, and every other packet is dropped over both.

`./lab reach` verifies the network. It puts an unknown machine in each zone, tries every port that something listens on and 19 usual ones, over IPv4 and IPv6, and compares the answers with the `connections.json` files. An open path that no file lists is a finding, and so is a listed connection that is dropped.

[SP-017's lab](../labs/SP-017/) puts a policy manager in charge of its own eight machines. Their rules are text in a repository, each with an owner, a reason and an end date. While that lab is up, machines in the Users zone reach the firewall and none of their neighbours, as on a switch with protected ports.

`LAB_NET=10.99 ./lab up SP-057` moves 10.77.0.0/16 if it conflicts with one of your own networks. SP-059's pods and services have networks of their own, 10.78.0.0/16 and 10.79.0.0/16, behind the worker node.

## The box

What runs in a lab stays in the lab. The box is built so that somebody who controls a container finds no way to the internet, to your own network or to the machine underneath. It works without a firewall of your own, though a second one never hurts.

| Layer | What it does |
|---|---|
| Zones | No zone has a route out. The firewall between the zones has none either |
| Name lookups | Each container that stays asks a name server that leads nowhere. Docker would otherwise pass unknown names on to the internet, and a name can carry data |
| The machine underneath | A rule drops whatever goes from a lab network to anywhere else, and the lookups that Docker would pass on. After a restart the rule is there before Docker is, and Docker doesn't start without it |
| Containers | None has a right that reaches the machine underneath, and most have no rights at all. A guest's desk also has a limit on processors, processes and memory |
| Docker's socket | One small program holds it. It has no network, and tells the identity service a container's image and labels |
| Shared folders | Some containers write into folders of the lab on this machine. A link there could lead the lab's own scripts to another file, so one link counts as a hole in the box |

`./lab box` tries to get out from every network of the lab, by connection and by name lookup, and looks at how each container was started. `./lab play` runs a shorter version before each round. If something gets out, or if the check can't run, the round doesn't start.

- SP-059 runs a Kubernetes cluster in containers, and the cluster's three machines have every right on the machine underneath. Use a virtual machine that you can throw away.
- While a lab is up, your own `docker pull` can't look up names. `./lab up` and `./lab install` open the lookups while they fetch images. `./lab down` takes the box away.
- `./lab stop` stops everything at once. Nothing is deleted, and `./lab up` starts it again.
- After a restart of the machine, run `./lab up` with your labs again. The firewall waits for that, and until then nothing passes from one zone to another.
- A lab stops by itself 12 hours after `./lab up`. `./lab lease 24` gives it 24 hours from now.
- During a round the rule on the machine is looked at every ten seconds. If it's missing and can't be loaded again, everything in the lab stops.
- The box adds two services (`osa-box` and `osa-lease`) and a setting for Docker's own service. `./lab down` removes them.
- Events and attacks are fixed scripts, and the data is made up. Keep your own keys and accounts off the machine.
- An agent may take a defender's desk ([AGENTS.md](../AGENTS.md)). The labs have no seat for an agent on the attacking side.

## Tools to add

| Command | Adds | Download |
| --- | --- | --- |
| `./lab up SP-059 --with soc` | [The virtual SOC](../soc/): Wazuh with our detection rules, and attacks to run with `./lab detect`. Needs 5 GB of memory more | 1.5 GB |
| `./lab kali` | A Kali Linux workstation in the external network zone (Outside), with a dozen of its tools and no way to the internet or the VM | 200 MB |
| `./lab kali --at users` | The same workstation as an unknown machine in an internal zone: `users`, `dmz`, `build` or any other that is up | |
| `./lab kali --desktop` | The same workstation with a desktop and Firefox, over VNC on a Unix socket that only your SSH account can open | 175 MB |

## What the install changes

`./lab install` changes the VM itself in four ways: it installs `docker.io` and `docker-compose-v2` from Ubuntu's packages, adds your account to the `docker` group, raises two inotify limits in `/etc/sysctl.d/90-osa-labs.conf`, and sets a notice and a welcome for sign-in. `./lab welcome off` takes those two away. Everything else a lab makes is in containers and in `~/.osa-labs`, and `./lab down` removes it.

The VM needs HTTPS to GitHub, `dl.k8s.io`, `istio.io`, the container registries, PyPI and Alpine's package mirror, for `install` and the first `up`. We test on 8 virtual CPUs and 16 GB of memory.
