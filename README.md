# OSA labs

Working labs for the patterns of [Open Security Architecture](https://www.opensecurityarchitecture.org). A lab builds a pattern from code on one Linux machine, then tests the pattern's steps one by one.

## Use a virtual machine

We recommend a virtual machine (VM) that you can throw away, and that's how we test every lab. `lab install` adds Docker and changes a few kernel settings, and some labs watch the kernel for attacks, so give a lab a machine of its own.

The labs hold made-up services and data, with simple keys. Everything listens on the machine itself. Keep it that way: close the VM to the internet, and keep it away from your own systems.

Our test machine is a VM with Ubuntu 24.04 on x86-64, 8 virtual CPUs and 16 GB of memory. SP-059, the largest lab so far, uses about 4 GB of that memory and asks for 30 GB of free disk, so a smaller VM may do.

## Containers first

Inside the VM everything we can put in a container runs in one. A lab starts fast, leaves little behind, and can be built again from nothing in minutes.

Each pattern gets the smallest setup that can show its steps. For many patterns that is a few containers from a Docker Compose file, such as SP-057. SP-059 is about a container platform, so its lab builds a Kubernetes cluster, and the cluster's three machines are containers too. A part that needs a kernel or hardware of its own gets a stand-in, and `parts.json` says so.

## Try one

You need the VM above and an account on it with sudo.

```
./lab install SP-057   # what this lab needs, each file and image checked against its pinned checksum
./lab up SP-057
./lab guide            # the people in the lab, the ways in, and what to try first
./lab test
./lab down
```

`./lab help` lists every command.

SP-057 is the small one: about 350 MB to download, and up in half a minute. SP-059 builds a cluster and downloads about 1.8 GB.

Add `--with soc` to `./lab up SP-059` for [the virtual SOC](soc/): a SIEM beside the lab, harmless attacks to run, and detection rules to write and improve. It downloads about 1.5 GB more and needs a VM with 16 GB of memory.

`./lab kali` opens a Kali Linux workstation on the outside of the lab network, with a dozen of Kali's tools. It reaches what the lab opens to the outside, and has no way to the internet or to the VM. The first run downloads about 200 MB.

`./lab kali --desktop` gives the same workstation a desktop with Firefox, about 175 MB more. Its screen is a file on the VM that only your account can open, so no port opens for it. The command prints the SSH line that brings the screen to your own computer, and the address for your VNC viewer.

## Put labs together

Name two labs and they share one network, one set of people and each other's services:

```
./lab install SP-057 SP-059
./lab up SP-057 SP-059
```

SP-059's cluster then keeps the key of its database in SP-057's key service. `./lab test` runs the checks of both labs, and then those that only the two together can show, such as what the cluster does while the key service is down.

## What is here

- `base/` holds the cluster and the tools that every lab shares.
- `soc/` holds the virtual SOC, which plugs into a lab.
- `services/` holds what several labs share: the key service and the identity service.
- `labs/` has a folder for each pattern, named by the pattern's number.
- `parts.json` says how a lab simulates each kind of part that the patterns share: with real software, with a stand-in, or as an exercise for people. `python3 coverage.py <path to osa-data>` counts how much of each pattern that covers.
- `results.json` in each lab is the last run: the date, the versions, and whether each step was tested in full, in part or not at all.
- `about.json` in each lab says what it builds and what it needs. The pattern's page shows it.
- `uses.txt` names the labs that a lab stands on. `lab up` starts those first.
- `guide.json` in each lab names its people, the ways in and first things to try. `people.json` holds the cast that all labs share.
- `with/` in a lab holds what it adds when another lab is up beside it, and the tests for that.
- `./lab readme` writes each lab's README from these files, so they all read alike. A check on GitHub fails when one is out of step.

[Pattern Labs](https://www.opensecurityarchitecture.org/foundations/pattern-labs/) explains how to read the results and how we make a lab.

<!-- labs -->

| Lab | Pattern | Steps tested | Last run |
| --- | --- | --- | --- |
| [SP-037](labs/SP-037/) | [Privileged User Management](https://www.opensecurityarchitecture.org/patterns/sp-037/) | 4 of 16 in full | 2026-12-28 |
| [SP-040](labs/SP-040/) | [Post-Quantum Cryptography and Quantum Readiness](https://www.opensecurityarchitecture.org/patterns/sp-040/) | 8 of 16 in full | 2026-12-28 |
| [SP-057](labs/SP-057/) | [Workload Identity and Secrets](https://www.opensecurityarchitecture.org/patterns/sp-057/) | 7 of 13 in full | 2026-12-28 |
| [SP-058](labs/SP-058/) | [Software Supply Chain](https://www.opensecurityarchitecture.org/patterns/sp-058/) | 8 of 13 in full | 2026-12-28 |
| [SP-059](labs/SP-059/) | [Container Platform](https://www.opensecurityarchitecture.org/patterns/sp-059/) | 11 of 15 in full | 2026-12-28 |
| [SP-071](labs/SP-071/) | [Critical Role Separation](https://www.opensecurityarchitecture.org/patterns/sp-071/) | 9 of 16 in full | 2026-12-28 |

<!-- end -->

## The lab network

Every lab uses the same zones, taken from [SP-016 DMZ Module](https://www.opensecurityarchitecture.org/patterns/sp-016/), [SP-017 Network Zones and Segmentation](https://www.opensecurityarchitecture.org/patterns/sp-017/) and [SP-026 PCI Full Environment](https://www.opensecurityarchitecture.org/patterns/sp-026/). The third number of an address says the zone.

| Zone | Subnet | What is there |
| --- | --- | --- |
| Outside | 203.0.113.0/24 | Customers, partners and attackers |
| DMZ | 10.77.10.0/24 | Web servers, web application firewall, mail gateway |
| Applications | 10.77.20.0/24 | Business services and jobs |
| Data | 10.77.30.0/24 | Databases, and the services in front of them |
| Shared services | 10.77.40.0/24 | Keys, identities, sign-in, code |
| Administration | 10.77.50.0/24 | The people who run the platform |
| Security | 10.77.60.0/24 | The virtual SOC |
| Users | 10.77.70.0/24 | Staff computers |
| Card systems | 10.77.80.0/24 | Card data |
| Recovery | 10.77.90.0/24 | The backup vault |
| Build machines | 10.77.100.0/24 | Machines that run other people's code |
| Old systems | 10.77.110.0/24 | Systems that can't be updated. Only their gateway may reach them |

One firewall stands between the zones, at `.1` in each. A lab lists the connections it needs in `connections.json`, each with a reason, and everything else is closed. Ping follows the same list between the server zones, and is dropped from outside and from the users' zone, as in many organisations. A zone has no way out to the internet. `LAB_NET=10.99 ./lab up SP-057` moves the whole network when 10.77 clashes with one of yours.

SP-059's cluster stands in the Applications zone. Its pods and services keep networks of their own, 10.78.0.0/16 and 10.79.0.0/16.

## How the tests work

Before we publish a result we build the lab on the VM, run every check, destroy the lab, build it again from the code and run every check again. We publish a run when all its checks pass.

- Each test carries the name of the pattern's step it tries.
- A test that expects a refusal has a control: the same probe where it should work.
- A probe counts only an answer from the far end.
- A step that the lab can show only in part says what is still to test.

## Licence

The code is under Apache 2.0. The patterns are under CC BY-SA 4.0.
