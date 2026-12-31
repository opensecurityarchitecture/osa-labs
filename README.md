# OSA labs

Reference builds and tests for the patterns of [Open Security Architecture](https://www.opensecurityarchitecture.org). Each lab builds one pattern from code on a single Linux VM, and runs the tests that the pattern gives for its steps.

The labs run open-source products such as Kubernetes, Keycloak, nginx, Squid and Wazuh. Small programs of our own fill the gaps between them, and stubs answer for the outside world, such as a bank or a supplier. All labs share one network, one set of people and one set of services, so you can combine them.

| Use | What you do | Start with |
| --- | --- | --- |
| Validate a pattern | Run its tests, change a setting and see which checks fail | `./lab test` |
| Refine a design | Change a product, a rule or a connection, and test again before you build it | `./lab up` and `./lab test` after each change |
| Learn a product | Run and secure it as a company would, with network zones, single sign-on, certificates and central logs | `./lab guide`, with a lab from [Products](#products) |
| Test detection and response | Run attacks, measure the time to detection and tune the rules | `./lab detect`, with [the virtual SOC](soc/) |
| Run a CTF or an exercise | Set a red team or a scripted attack against your defenders, people or AI agents. [AGENTS.md](AGENTS.md) has the rules for an agent | `./lab play` and `./lab invite`, in [Scenarios](#scenarios) |

## Labs

<!-- labs -->

| Lab | Pattern | Steps tested | Checks passed | Last run | VM memory | Disk | Download |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [SP-008](labs/SP-008/) | [Public Web Server](https://www.opensecurityarchitecture.org/patterns/sp-008/) | 8 in full, 8 in part, of 16 | 80 of 80 | 2026-12-30 | 4 GB | 7 GB | 550 MB |
| [SP-010](labs/SP-010/) | [Identity Management](https://www.opensecurityarchitecture.org/patterns/sp-010/) | 9 in full, 6 in part, of 16 | 67 of 67 | 2026-12-31 | 4 GB | 7 GB | 650 MB |
| [SP-016](labs/SP-016/) | [DMZ Module](https://www.opensecurityarchitecture.org/patterns/sp-016/) | 8 in full, 8 in part, of 16 | 54 of 54 | 2026-12-31 | 4 GB | 7 GB | 650 MB |
| [SP-017](labs/SP-017/) | [Network Zones and Segmentation](https://www.opensecurityarchitecture.org/patterns/sp-017/) | 7 in full, 7 in part, of 16 | 53 of 53 | 2026-12-30 | 4 GB | 7 GB | 550 MB |
| [SP-026](labs/SP-026/) | [PCI Full Environment](https://www.opensecurityarchitecture.org/patterns/sp-026/) | 5 in full, 9 in part, of 16 | 35 of 35 | 2026-12-30 | 4 GB | 8 GB | 600 MB |
| [SP-028](labs/SP-028/) | [Secure DevOps Pipeline](https://www.opensecurityarchitecture.org/patterns/sp-028/) | 8 in full, 8 in part, of 16 | 53 of 53 | 2026-12-31 | 4 GB | 6 GB | 550 MB |
| [SP-029](labs/SP-029/) | [Zero Trust Architecture](https://www.opensecurityarchitecture.org/patterns/sp-029/) | 9 in full, 7 in part, of 16 | 77 of 77 | 2026-12-30 | 6 GB | 9 GB | 950 MB |
| [SP-030](labs/SP-030/) | [API Security](https://www.opensecurityarchitecture.org/patterns/sp-030/) | 10 in full, 6 in part, of 16 | 71 of 71 | 2026-12-30 | 6 GB | 9 GB | 950 MB |
| [SP-031](labs/SP-031/) | [Security Monitoring and Response](https://www.opensecurityarchitecture.org/patterns/sp-031/) | 5 in full, 11 in part, of 16 | 55 of 55 | 2026-12-30 | 12 GB | 12 GB | 2.2 GB |
| [SP-032](labs/SP-032/) | [Modern Authentication](https://www.opensecurityarchitecture.org/patterns/sp-032/) | 8 in full, 8 in part, of 16 | 70 of 70 | 2026-12-30 | 6 GB | 9 GB | 900 MB |
| [SP-036](labs/SP-036/) | [Incident Response](https://www.opensecurityarchitecture.org/patterns/sp-036/) | 3 in full, 13 in part, of 16 | 37 of 37 | 2026-12-30 | 2 GB | 3 GB | 300 MB |
| [SP-037](labs/SP-037/) | [Privileged User Management](https://www.opensecurityarchitecture.org/patterns/sp-037/) | 4 in full, 12 in part, of 16 | 52 of 52 | 2026-12-30 | 4 GB | 6 GB | 350 MB |
| [SP-038](labs/SP-038/) | [Vulnerability Management and Patching](https://www.opensecurityarchitecture.org/patterns/sp-038/) | 7 in full, 9 in part, of 16 | 39 of 39 | 2026-12-30 | 2 GB | 3 GB | 400 MB |
| [SP-040](labs/SP-040/) | [Post-Quantum Cryptography and Quantum Readiness](https://www.opensecurityarchitecture.org/patterns/sp-040/) | 8 in full, 6 in part, of 16 | 34 of 34 | 2026-12-30 | 2 GB | 3 GB | 110 MB, and 200 MB more for Kit's workstation |
| [SP-047](labs/SP-047/) | [Secure Agentic AI Frameworks](https://www.opensecurityarchitecture.org/patterns/sp-047/) | 4 in full, 12 in part, of 16 | 58 of 58 | 2026-12-30 | 2 GB | 3 GB | 250 MB |
| [SP-049](labs/SP-049/) | [AI in Security Operations](https://www.opensecurityarchitecture.org/patterns/sp-049/) | 8 in full, 8 in part, of 16 | 62 of 62 | 2026-12-31 | 14 GB | 16 GB | 4.8 GB |
| [SP-056](labs/SP-056/) | [Backup and Recovery Vault](https://www.opensecurityarchitecture.org/patterns/sp-056/) | 7 in full, 5 in part, of 12 | 52 of 52 | 2026-12-30 | 6 GB | 8 GB | 900 MB |
| [SP-057](labs/SP-057/) | [Workload Identity and Secrets](https://www.opensecurityarchitecture.org/patterns/sp-057/) | 8 in full, 5 in part, of 13 | 30 of 30 | 2026-12-30 | 4 GB | 5 GB | 350 MB |
| [SP-058](labs/SP-058/) | [Software Supply Chain](https://www.opensecurityarchitecture.org/patterns/sp-058/) | 8 in full, 4 in part, of 13 | 33 of 33 | 2026-12-30 | 4 GB | 6 GB | 550 MB |
| [SP-059](labs/SP-059/) | [Container Platform](https://www.opensecurityarchitecture.org/patterns/sp-059/) | 11 in full, 4 in part, of 15 | 38 of 38 | 2026-12-31 | 8 GB | 30 GB | 1.8 GB |
| [SP-062](labs/SP-062/) | [Data Loss and Insider Risk](https://www.opensecurityarchitecture.org/patterns/sp-062/) | 6 in full, 9 in part, of 15 | 59 of 59 | 2026-12-31 | 2 GB | 3 GB | 200 MB |
| [SP-071](labs/SP-071/) | [Critical Role Separation](https://www.opensecurityarchitecture.org/patterns/sp-071/) | 9 in full, 5 in part, of 16 | 36 of 36 | 2026-12-30 | 4 GB | 6 GB | 450 MB |
| [SP-074](labs/SP-074/) | [High Availability and Disaster Recovery](https://www.opensecurityarchitecture.org/patterns/sp-074/) | 7 in full, 9 in part, of 16 | 68 of 68 | 2026-12-31 | 4 GB | 6 GB | 600 MB |

<!-- end -->

"In full" means that every part of the step's test ran against real software. "In part" means that some of it is outstanding, and the lab's README says what. `results.json` in each lab lists every check.

## Products

Each lab holds its whole configuration as code, so you can read a setting beside the running product, change it and test again. The labs run one small copy of each product. Take sizing and high availability from the product's own documentation.

<!-- products -->

| Product | What it does in the labs | Licence | Labs |
| --- | --- | --- | --- |
| [Alpine's apk](https://gitlab.alpinelinux.org/alpine/apk-tools) | Makes, signs, checks and installs packages | GPL-2.0-only | [SP-038](labs/SP-038/) |
| [Calico](https://github.com/projectcalico/calico) | Network policies in the cluster | Apache-2.0 | [SP-059](labs/SP-059/) |
| [ClamAV](https://github.com/Cisco-Talos/clamav) | Malware scan of the copies before a service is rebuilt from them | GPL-2.0 | [SP-056](labs/SP-056/) |
| conntrack | Cuts the open connections of an isolated workload | part of Linux | [SP-059](labs/SP-059/) |
| [Cosign](https://github.com/sigstore/cosign) | Signs releases and checks the signatures | Apache-2.0 | [SP-008](labs/SP-008/), [SP-028](labs/SP-028/), [SP-058](labs/SP-058/), [SP-059](labs/SP-059/) |
| [Distribution registry](https://github.com/distribution/distribution) | Container image registry | Apache-2.0 | [SP-059](labs/SP-059/) |
| [etcd](https://github.com/etcd-io/etcd) | Holds the lease that says who may write. Two of its three members have to agree | Apache-2.0 | [SP-074](labs/SP-074/) |
| [Falco](https://github.com/falcosecurity/falco) | Reports suspicious behaviour inside containers | Apache-2.0 | [SP-059](labs/SP-059/) |
| [Fluent Bit](https://github.com/fluent/fluent-bit) | Ships logs | Apache-2.0 | [SP-016](labs/SP-016/), [SP-031](labs/SP-031/) |
| [Flux](https://github.com/fluxcd/flux2) | Applies the cluster's approved configuration from Git | Apache-2.0 | [SP-059](labs/SP-059/) |
| [Gemma](https://huggingface.co/google) | Google's open language models. The lab runs the E4B size without a graphics card | Apache-2.0 | [SP-049](labs/SP-049/) |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT | [SP-008](labs/SP-008/), [SP-016](labs/SP-016/), [SP-017](labs/SP-017/), [SP-028](labs/SP-028/), [SP-029](labs/SP-029/), [SP-030](labs/SP-030/), [SP-031](labs/SP-031/), [SP-032](labs/SP-032/), [SP-058](labs/SP-058/), [SP-071](labs/SP-071/) |
| [HAProxy](https://github.com/haproxy/haproxy) | Load balancer: directs customers to a site, checks each server and refuses load in a set order | GPL-2.0-or-later | [SP-074](labs/SP-074/) |
| [Istio](https://github.com/istio/istio) | Service mesh and cluster entrance, with mutual TLS and access rules | Apache-2.0 | [SP-059](labs/SP-059/) |
| [Keycloak](https://github.com/keycloak/keycloak) | Sign-in service: OpenID Connect, passkeys and account provisioning | Apache-2.0 | [SP-010](labs/SP-010/), [SP-029](labs/SP-029/), [SP-030](labs/SP-030/), [SP-032](labs/SP-032/), [SP-056](labs/SP-056/) |
| [Kubernetes in kind](https://github.com/kubernetes-sigs/kind) | Container platform | Apache-2.0 | [SP-059](labs/SP-059/) |
| [Kyverno](https://github.com/kyverno/kyverno) | Admission rules in the cluster, such as signed images only | Apache-2.0 | [SP-059](labs/SP-059/) |
| [llama.cpp](https://github.com/ggml-org/llama.cpp) | Runs a language model from one file, on processors without a graphics card | MIT | [SP-049](labs/SP-049/) |
| [ModSecurity with the OWASP Core Rule Set](https://github.com/coreruleset/modsecurity-crs-docker) | Web application firewall | Apache-2.0 | [SP-016](labs/SP-016/) |
| nftables | Firewall between the network zones | part of Linux | [SP-016](labs/SP-016/), [SP-017](labs/SP-017/), [SP-026](labs/SP-026/), [SP-029](labs/SP-029/), [SP-030](labs/SP-030/), [SP-031](labs/SP-031/), [SP-032](labs/SP-032/), [SP-036](labs/SP-036/), [SP-056](labs/SP-056/), [SP-074](labs/SP-074/) |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause | [SP-008](labs/SP-008/), [SP-010](labs/SP-010/), [SP-016](labs/SP-016/), [SP-028](labs/SP-028/), [SP-030](labs/SP-030/), [SP-032](labs/SP-032/), [SP-040](labs/SP-040/), [SP-058](labs/SP-058/), [SP-071](labs/SP-071/) |
| [Open Policy Agent](https://github.com/open-policy-agent/opa) | Decides from written rules whether a call may be made | Apache-2.0 | [SP-047](labs/SP-047/) |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 | [SP-008](labs/SP-008/), [SP-026](labs/SP-026/), [SP-028](labs/SP-028/), [SP-037](labs/SP-037/), [SP-056](labs/SP-056/), [SP-057](labs/SP-057/), [SP-058](labs/SP-058/), [SP-071](labs/SP-071/), [SP-074](labs/SP-074/) |
| [OpenSSH](https://github.com/openssh/openssh-portable) | Remote administration, with certificates | BSD, and freer | [SP-031](labs/SP-031/), [SP-037](labs/SP-037/) |
| [OpenSSL](https://github.com/openssl/openssl) | Post-quantum key exchange and signatures | Apache-2.0 | [SP-040](labs/SP-040/) |
| [Patroni](https://github.com/patroni/patroni) | Follows the database that takes writes, and lets one copy at a time take over | MIT | [SP-074](labs/SP-074/) |
| [Postfix](https://github.com/vdukhovni/postfix) | Mail relay | IPL-1.0 or EPL-2.0 | [SP-016](labs/SP-016/) |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL | [SP-008](labs/SP-008/), [SP-010](labs/SP-010/), [SP-017](labs/SP-017/), [SP-026](labs/SP-026/), [SP-030](labs/SP-030/), [SP-056](labs/SP-056/), [SP-057](labs/SP-057/), [SP-059](labs/SP-059/), [SP-074](labs/SP-074/) |
| [restic](https://github.com/restic/restic) | Encrypted backups, with every file named after the sum of its content | BSD-2-Clause | [SP-056](labs/SP-056/) |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 | [SP-008](labs/SP-008/), [SP-010](labs/SP-010/), [SP-016](labs/SP-016/), [SP-017](labs/SP-017/), [SP-026](labs/SP-026/), [SP-028](labs/SP-028/), [SP-029](labs/SP-029/), [SP-030](labs/SP-030/), [SP-031](labs/SP-031/), [SP-032](labs/SP-032/), [SP-037](labs/SP-037/), [SP-038](labs/SP-038/), [SP-049](labs/SP-049/), [SP-057](labs/SP-057/), [SP-058](labs/SP-058/), [SP-071](labs/SP-071/) |
| [Squid](https://github.com/squid-cache/squid) | Outbound proxy with a list of allowed sites | GPL-2.0 | [SP-016](labs/SP-016/), [SP-030](labs/SP-030/) |
| [The Sleuth Kit](https://github.com/sleuthkit/sleuthkit) | Reads a disk image as evidence: which files it has, when each was written, and what is in them | IPL-1.0, CPL-1.0 and GPL-2.0-or-later | [SP-036](labs/SP-036/) |
| [Trivy](https://github.com/aquasecurity/trivy) | Scans images and packages for known vulnerabilities | Apache-2.0 | [SP-008](labs/SP-008/), [SP-058](labs/SP-058/) |
| [Unbound](https://github.com/NLnetLabs/unbound) | DNS resolver | BSD-3-Clause | [SP-016](labs/SP-016/) |
| [Versity S3 Gateway](https://github.com/versity/versitygw) | S3 storage with object lock, for records that nobody may change | Apache-2.0 | [SP-026](labs/SP-026/), [SP-031](labs/SP-031/), [SP-036](labs/SP-036/), [SP-047](labs/SP-047/), [SP-049](labs/SP-049/), [SP-056](labs/SP-056/), [SP-062](labs/SP-062/), [SP-074](labs/SP-074/) |
| [Wazuh](https://github.com/wazuh/wazuh) | SIEM: collects the records and searches them with detection rules | AGPL-3.0 for the engine, GPL-2.0 for the rest | [SP-031](labs/SP-031/), [SP-049](labs/SP-049/), [SP-059](labs/SP-059/) |

<!-- end -->

## Requirements

| | |
| --- | --- |
| Machine | A disposable VM, and an account on it with sudo. We test every lab this way |
| System | Ubuntu 24.04 LTS on x86-64 |
| Size | The table above lists the memory and disk for each lab. We test on 8 virtual CPUs and 16 GB of memory |
| Outbound | HTTPS to GitHub, `dl.k8s.io`, `istio.io`, the container registries, PyPI and Alpine's package mirror, for `install` and the first `up` |
| Inbound | SSH from your own machine. Keep every other port closed: the labs contain test keys and services with known weaknesses |

`./lab install` changes the VM itself in four ways: it installs `docker.io` and `docker-compose-v2` from Ubuntu's packages, adds your account to the `docker` group, raises two inotify limits in `/etc/sysctl.d/90-osa-labs.conf`, and sets a notice and a welcome for sign-in. `./lab welcome off` takes those two away. Everything else a lab makes is in containers and in `~/.osa-labs`, and `./lab down` removes it.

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
| `./lab kali` | A Kali Linux workstation in the external network zone (Outside), with a dozen of its tools and no way to the internet or the VM | 200 MB |
| `./lab kali --at users` | The same workstation as an unknown machine in an internal zone: `users`, `dmz`, `build` or any other that is up | |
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

"VM memory" in the first table is the size of a VM for that lab alone. In our last runs the checks of a lab used between 30% and 60% of it. Those figures aren't additive, because each includes Ubuntu and the labs that it requires. To size a VM for several labs, add up the "Adds" column below: Ubuntu's row, each lab that you start, and each lab that those require, counted once. Leave headroom for the checks and the desks. We test on 16 GB.

<!-- memory -->

|  | Adds | Alone on a VM | Peak, during its checks |
| --- | --- | --- | --- |
| Ubuntu and Docker | 0.9 GB |  |  |
| [SP-008](labs/SP-008/) | 0.1 GB | 1.4 GB, with SP-057 and SP-058 | 1.7 GB |
| [SP-010](labs/SP-010/) | 0.9 GB | 1.7 GB, with SP-057 | 1.9 GB |
| [SP-016](labs/SP-016/) | 0.3 GB | 1.6 GB, with SP-017, SP-057 and SP-058 | 2.2 GB |
| [SP-017](labs/SP-017/) | 0.2 GB | 1.5 GB, with SP-057 and SP-058 | 1.9 GB |
| [SP-026](labs/SP-026/) | 0.2 GB | 1.6 GB, with SP-008, SP-057 and SP-058 | 2.1 GB |
| [SP-028](labs/SP-028/) | 0.1 GB | 1.4 GB, with SP-057 and SP-058 | 1.8 GB |
| [SP-029](labs/SP-029/) | 0.2 GB | 2.4 GB, with SP-010, SP-032, SP-057 and SP-058 | 2.9 GB |
| [SP-030](labs/SP-030/) | 0.2 GB | 2.4 GB, with SP-010, SP-032, SP-057 and SP-058 | 2.7 GB |
| [SP-031](labs/SP-031/) | 0.3 GB | 5.5 GB, with SP-057, SP-058 and the virtual SOC | 5.9 GB |
| [SP-032](labs/SP-032/) | 0.1 GB | 2.2 GB, with SP-010, SP-057 and SP-058 | 2.6 GB |
| [SP-036](labs/SP-036/) | 0.3 GB | 1.1 GB | 1.2 GB |
| [SP-037](labs/SP-037/) | 0.1 GB | 1.1 GB, with SP-057 | 1.2 GB |
| [SP-038](labs/SP-038/) | 0.4 GB | 1.4 GB, with SP-057 | 1.5 GB |
| [SP-040](labs/SP-040/) | 0.0 GB | 0.9 GB | 1.0 GB |
| [SP-047](labs/SP-047/) | 0.3 GB | 1.1 GB | 1.3 GB |
| [SP-049](labs/SP-049/) | 0.1 GB | 8.2 GB, with SP-031, SP-057, SP-058 and the virtual SOC | 8.7 GB |
| [SP-056](labs/SP-056/) | 0.2 GB | 2.0 GB, with SP-010 and SP-057 | 2.8 GB |
| [SP-057](labs/SP-057/) | 0.2 GB | 1.0 GB | 1.1 GB |
| [SP-058](labs/SP-058/) | 0.2 GB | 1.3 GB, with SP-057 | 1.7 GB |
| [SP-059](labs/SP-059/) | 2.7 GB | 3.7 GB | 4.0 GB |
| [SP-062](labs/SP-062/) | 0.1 GB | 0.9 GB | 1.0 GB |
| [SP-071](labs/SP-071/) | 0.2 GB | 1.2 GB, with SP-057 | 1.3 GB |
| [SP-074](labs/SP-074/) | 0.9 GB | 1.5 GB | 1.7 GB |
| [The virtual SOC](soc/) | 4.4 GB |  |  |
| Everything at once | 13.4 GB |  |  |

The first two columns were measured with the labs idle. Measured on 2026-12-31, on a VM with 16 GB of memory.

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

|  | SP-008 | SP-010 | SP-016 | SP-017 | SP-026 | SP-028 | SP-029 | SP-030 | SP-031 | SP-032 | SP-036 | SP-037 | SP-038 | SP-040 | SP-047 | SP-049 | SP-056 | SP-057 | SP-058 | SP-059 | SP-062 | SP-071 | SP-074 |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| [SP-008](labs/SP-008/) |  | · | · | · | ○ | · | · | · | · | · | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-010](labs/SP-010/) | · |  | · | · | · | · | · | ○ | · | ○ | · | · | · | · | · | · | ○ | ● | · | · | ? | · | · |
| [SP-016](labs/SP-016/) | · | · |  | ● | · | · | · | · | · | · | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-017](labs/SP-017/) | · | · | ○ |  | · | · | · | · | · | · | · | +6 | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-026](labs/SP-026/) | ● | · | · | · |  | · | · | · | · | · | · | · | · | · | · | · | · | ● | · | · | ? | · | · |
| [SP-028](labs/SP-028/) | · | · | · | · | · |  | · | · | · | · | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-029](labs/SP-029/) | · | · | · | · | · | · |  | · | · | ● | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-030](labs/SP-030/) | · | ● | · | · | · | · | · |  | · | ● | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-031](labs/SP-031/) | · | · | · | · | · | · | · | · |  | · | · | · | · | · | · | ○ | · | ● | ● | · | ? | · | · |
| [SP-032](labs/SP-032/) | · | ● | · | · | · | · | ○ | ○ | · |  | · | · | · | · | · | · | · | ● | ● | · | ? | · | · |
| [SP-036](labs/SP-036/) | · | · | · | · | · | · | · | · | · | · |  | · | · | · | · | · | · | · | · | · | ? | · | · |
| [SP-037](labs/SP-037/) | · | · | · | +6 | · | · | · | · | · | · | · |  | · | · | · | · | · | ● | · | · | ? | · | · |
| [SP-038](labs/SP-038/) | · | · | · | · | · | · | · | · | · | · | · | · |  | · | · | · | · | ● | · | · | ? | · | · |
| [SP-040](labs/SP-040/) | · | · | · | · | · | · | · | · | · | · | · | · | · |  | · | · | · | · | · | · | ? | · | · |
| [SP-047](labs/SP-047/) | · | · | · | · | · | · | · | · | · | · | · | · | · | · |  | · | · | · | · | · | ? | · | · |
| [SP-049](labs/SP-049/) | · | · | · | · | · | · | · | · | ● | · | · | · | · | · | · |  | · | ● | · | · | ? | · | · |
| [SP-056](labs/SP-056/) | · | ● | · | · | · | · | · | · | · | · | · | · | · | · | · | · |  | · | · | · | ? | · | · |
| [SP-057](labs/SP-057/) | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | · | ○ | ○ | · | · | ○ | · |  | ○ | +9 | ? | ○ | · |
| [SP-058](labs/SP-058/) | ○ | · | ○ | ○ | · | ○ | ○ | ○ | ○ | ○ | · | · | · | · | · | · | · | ● |  | · | ? | · | · |
| [SP-059](labs/SP-059/) | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | +9 | · |  | ? | · | · |
| [SP-062](labs/SP-062/) | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? |  | ? | ? |
| [SP-071](labs/SP-071/) | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | ● | · | · | ? |  | · |
| [SP-074](labs/SP-074/) | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | · | ? | · |  |

### Interfaces between labs

| Lab | With | How | Interface | Purpose |
| --- | --- | --- | --- | --- |
| [SP-008](labs/SP-008/) | SP-057 | requires | image `osa-service:lab`, SPIFFE identities for `shopfront`, `deployer` | The key service hands out the website's database accounts and keeps the secret behind its sessions. SPIRE issues the identities of the website and the deployer |
| [SP-008](labs/SP-008/) | SP-058 | requires | `code.osa.test:8444`, image `osa-supply:lab` | The code server, the clean build machine and the signer make each release of the website, and the deployer checks the signature before it goes live |
| [SP-010](labs/SP-010/) | SP-057 | requires | image `osa-service:lab`, SPIFFE identities for `people`, `hr`, `leave`, `expenses` | SPIRE issues the identities of the people service and the applications, which sign in to each other with them. The lab's certificate authority signs the certificates of the sign-in service |
| [SP-016](labs/SP-016/) | SP-017 | requires | `policy.osa.test:8443`, image `osa-zones:lab` | The register of rules, with its two people, decides for both firewalls. The policy manager signs one set, and each firewall loads its part |
| [SP-016](labs/SP-016/) | SP-057 | requires | SPIFFE identities for `outer-firewall` | The lab's certificate authority, and SPIRE for the program on the outer firewall |
| [SP-016](labs/SP-016/) | SP-058 | requires | `code.osa.test:8443` | The rules are files on the code server |
| [SP-017](labs/SP-017/) | SP-057 | requires | image `osa-service:lab`, SPIFFE identities for `policy`, `zone-firewall`, `flow-records`, `ledger`, `ledger-db-guard` | SPIRE issues the identities of the policy manager, the firewall's program, the records and the ledger. The lab's certificate authority signs the certificates of the servers and the people |
| [SP-017](labs/SP-017/) | SP-058 | requires | `code.osa.test:8443` | The code server keeps the network's rules: a rule goes live from the main branch, after a check and a second person's approval |
| [SP-017](labs/SP-017/) | SP-037 | extends, 6 of 6 checks pass | `ledger.osa.test:22` | SP-037's broker becomes the one way to a server's administration port. SP-017's rule for that port names the broker, so the firewall turns away an administrator's own computer and every other machine in the administration zone. |
| [SP-026](labs/SP-026/) | SP-008 | requires | `shopfront.osa.test:8444` | The shop sells, and says what an order costs. A customer pays on SP-026's own page, so the shop never sees a card. Changes to the shop take its release route |
| [SP-026](labs/SP-026/) | SP-057 | requires | `keys.osa.test:8200`, SPIFFE identities for `checkout`, `counter`, `card-payments`, `vault`, `card-log`, `page-watch` | The key service stands in for the hardware module: its keys can't be taken out, and two custodians set them up. SPIRE issues the identities of the payment programs |
| [SP-028](labs/SP-028/) | SP-057 | requires | `keys.osa.test:8200`, SPIFFE identities for `gate`, `tokens`, `production`, `archive` | OpenBao's transit engine signs the statement that each job gets from the token service. SPIRE issues the identities of the lab's services |
| [SP-028](labs/SP-028/) | SP-058 | requires | `code.osa.test:8444`, image `osa-supply:lab` | Its Gitea holds the code of the pipeline and runs the jobs. Its signer signs the releases, and its package registry holds them |
| [SP-029](labs/SP-029/) | SP-032 | requires | `signin-config.osa.test:8443`, image `osa-signin:lab` | The sign-in service with its approved settings, and the staff with their passkeys. This lab proposes the gateway there, and a second person approves it |
| [SP-029](labs/SP-029/) | SP-057 | requires | SPIFFE identities for `access-gateway`, `decision-point`, `device-health`, `plans`, `office-apps`, `plans-data`, `decision-log` | SPIRE issues the identities of the programs. The lab's certificate authority signs the rest |
| [SP-029](labs/SP-029/) | SP-058 | requires | `code.osa.test:8443`, `code.osa.test:8444` | The code server holds the access policy, a second person approves each change, and its build machine tries every refusal |
| [SP-030](labs/SP-030/) | SP-032 | requires | image `osa-signin:lab` | The sign-in service with its approved settings. This lab proposes three applications there, and a second person approves them |
| [SP-030](labs/SP-030/) | SP-010 | requires | `login.osa.test:8443`, `people.osa.test:8443` | The customers with their passkeys, and the service desk |
| [SP-030](labs/SP-030/) | SP-057 | requires | SPIFFE identities for `api`, `orders-api`, `api-config` | SPIRE issues the identities of the gateway, the service and the program that keeps the contract. The lab's certificate authority signs the rest |
| [SP-030](labs/SP-030/) | SP-058 | requires | `code.osa.test:8444`, `code.osa.test:8443` | The code server holds the contract, a second person approves each change, and its build machine tries every refusal |
| [SP-031](labs/SP-031/) | SP-057 | requires | image `osa-service:lab`, SPIFFE identities for `laptop-2`, `billing`, `arrivals`, `console`, `automation`, `isolation`, `rules-pipeline`, `cases`, `platform-watch` | SPIRE issues the identities of the platform's programs. The lab's certificate authority signs the certificates of the log agents, the collector and the archive |
| [SP-031](labs/SP-031/) | SP-058 | requires | `code.osa.test:8443` | The code server keeps the detection rules: a rule goes live from the main branch, after a test and a second person's approval |
| [SP-032](labs/SP-032/) | SP-010 | requires | `login.osa.test:8444`, `partner.osa.test:8443`, `people.osa.test:8443`, image `osa-people:lab` | The sign-in service with its people, passkeys, partner and watch. SP-032 adds applications, a check of the device and emergency accounts to the same realm |
| [SP-032](labs/SP-032/) | SP-057 | requires | SPIFFE identities for `portal`, `records-api`, `legacy-gateway`, `payroll-old`, `signin-config` | SPIRE issues the identities of the portal, the API, the gateway and the old payroll. The lab's certificate authority signs people's certificates |
| [SP-032](labs/SP-032/) | SP-058 | requires | `code.osa.test:8443` | The code server holds the approved settings of the sign-in service, and a second person approves each change there |
| [SP-037](labs/SP-037/) | SP-057 | requires | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `access`, `broker`, `recordings` | OpenBao signs an SSH certificate for each session, in a namespace of its own with one signing key per tier. SPIRE issues the identities of the request service, the broker and the recording store |
| [SP-038](labs/SP-038/) | SP-057 | requires | image `osa-service:lab`, SPIFFE identities for `patch`, `findings`, `scanner`, `greeting`, `web-1`, `web-2`, `app-1`, `app-2`, `app-3`, `ring-1`, `ring-2` | SPIRE issues the identities of the patch service, the findings platform, the scanner, the filter and every system. The lab's certificate authority signs the rest |
| [SP-049](labs/SP-049/) | SP-031 | requires | `console.osa.test:8443`, image `osa-monitor:lab` | Its alerts, its archive, its isolation controls and the signed list of what may happen without a person |
| [SP-049](labs/SP-049/) | SP-057 | requires | SPIFFE identities for `ai-gate`, `ai-service`, `ai-register` | SPIRE issues the identities of the gateway, the service and the register of approved versions |
| [SP-056](labs/SP-056/) | SP-010 | requires | `login.osa.test:8443`, `login.osa.test:8444` | The company whose sign-in service, leave system and expenses system are backed up, and rebuilt in the clean room |
| [SP-058](labs/SP-058/) | SP-057 | requires | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `intake`, `release-signer`, `till` | OpenBao's transit engine signs each release with a key that never leaves it. SPIRE issues the identities of the intake, the signer and the till |
| [SP-059](labs/SP-059/) | SP-057 | extends, 9 of 9 checks pass | `keys.osa.test:8200` | The key that encrypts the cluster's database is then wrapped by SP-057's key service, and never stands on the cluster's own machine. The machine signs in to the key service with a certificate, whose key the lab keeps in a file. In production, keep that key in the machine's TPM. |
| [SP-071](labs/SP-071/) | SP-057 | requires | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `critical-actions`, `oversight` | The gate stands in front of SP-057's OpenBao: its rules, roles and leases change through one approved workflow. SPIRE issues the identities of that workflow and of the oversight zone |

<!-- end -->

`./lab readme` derives these tables from `uses.txt`, `with/`, `together.json`, `memory.json`, `connections.json`, `workloads.json`, the Compose files and the endpoints that each lab's code calls. It stops, and the check on GitHub fails, when a lab calls a service that its `uses.txt` leaves out, names a lab that it never calls, or claims an address that belongs to another lab.

## The lab network

Every machine and service has a name under `osa.test`, such as `shop.osa.test`. `.test` is [reserved for testing](https://www.rfc-editor.org/rfc/rfc6761#section-6.2), so these names exist in the lab alone.

The zones come from [SP-016 DMZ Module](https://www.opensecurityarchitecture.org/patterns/sp-016/), [SP-017 Network Zones and Segmentation](https://www.opensecurityarchitecture.org/patterns/sp-017/) and [SP-026 PCI Full Environment](https://www.opensecurityarchitecture.org/patterns/sp-026/). Each is a Docker network named `osa-<zone>`, and the third octet says which.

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

[SP-017's lab](labs/SP-017/) puts a policy manager in charge of its own eight machines. Their rules are text in a repository, each with an owner, a reason and an end date. While that lab is up, machines in the Users zone reach the firewall and none of their neighbours, as on a switch with protected ports.

`LAB_NET=10.99 ./lab up SP-057` moves 10.77.0.0/16 if it conflicts with one of your own networks. SP-059's pods and services have networks of their own, 10.78.0.0/16 and 10.79.0.0/16, behind the worker node.

### Names and addresses

Every lab uses the same `/etc/hosts`, written from `base/names.txt`.

<!-- names -->

| Address | Name | Lab | Service |
| --- | --- | --- | --- |
| `203.0.113.30` | `public.osa.test` | SP-058 | A package registry on the internet, with good and bad packages (nginx) |
| `203.0.113.40` | `partner.osa.test` | SP-010 | The firm of accountants, a partner with a sign-in service of its own |
| `203.0.113.80` | `supplier.labs.test` | SP-030 | A supplier's API on the lab's internet, which can misbehave when a test asks for it |
| `203.0.113.50` | `login.labs.test` | SP-010 | Kit's copy of the sign-in page, on an address that looks like ours |
| `203.0.113.60` | `bank.osa.test` | SP-026 | The bank that approves a card payment, with a certificate authority of its own |
| `203.0.113.70` | `internet.osa.test` | SP-016 | What stands in for the internet: three sites, a mail server and a name server |
| `10.77.10.10` | `shop.osa.test` | SP-059 | Istio's entrance to the cluster |
| `10.77.10.20` | `intake.osa.test` | SP-058 | The way in for packages: checksum, scan and approval |
| `10.77.10.30` | `www.osa.test` | SP-040 | The public site (nginx) |
| `10.77.10.31` | `payments.osa.test` | SP-040 | An interface for partners, with post-quantum key exchange only (nginx) |
| `10.77.10.50` | `store.osa.test` | SP-008 | The edge of the shop's website: TLS and a limit for each client (nginx) |
| `10.77.10.80` | `api.osa.test` | SP-030 | The API gateway: nginx, with the checks of each call in its JavaScript module |
| `10.77.10.81` | `egress-proxy.osa.test` | SP-030 | Squid: the only way out for the orders API, to a short list of hosts |
| `10.77.10.82` | `access-gateway.osa.test` | SP-029 | One way in to every application: a computer, a person and a grant for each |
| `10.77.10.40` | `login.osa.test` | SP-010 | Keycloak behind nginx: the pages where people sign in, and on port 8444 its administration |
| `10.77.10.60` | `checkout.osa.test` | SP-026 | The payment page, apart from the shop |
| `10.77.10.70` | `front.osa.test` | SP-016 | The reverse proxy, with OWASP's Core Rule Set (nginx and ModSecurity) |
| `10.77.10.71` | `mail-in.osa.test` | SP-016 | Takes mail from outside (Postfix) |
| `10.77.10.72` | `web-proxy.osa.test` | SP-016 | The way out for web traffic (Squid) |
| `10.77.10.73` | `resolver.osa.test` | SP-016 | Looks up names outside, and checks their signatures (Unbound) |
| `10.77.10.74` | `mail-out.osa.test` | SP-016 | Sends mail outside (Postfix) |
| `10.77.10.75` | `name-server.osa.test` | SP-016 | Answers the world about our public names (Unbound) |
| `10.77.40.10` | `keys.osa.test` | SP-057 | OpenBao: key-value, transit, database and SSH engines, with sign-in by client certificate |
| `10.77.40.20` | `identity.osa.test` | SP-057 | SPIRE server and agent: X.509 identities for workloads |
| `10.77.40.30` | `critical.osa.test` | SP-071 | Gitea, where a critical action is asked for and approved |
| `10.77.40.31` | `critical-workflow.osa.test` | SP-071 | The program that carries out an approved critical action, and writes it down first |
| `10.77.40.40` | `code.osa.test` | SP-058 | Gitea: repositories, runners, and the package registry for releases |
| `10.77.40.50` | `directory.osa.test` | SP-037 | A tier 0 system, reached over SSH |
| `10.77.40.60` | `access.osa.test` | SP-037 | The service that takes requests for access |
| `10.77.40.70` | `tokens.osa.test` | SP-028 | The token service: a build job's statement for a credential that lasts minutes |
| `10.77.40.81` | `sign-in-server.osa.test` | SP-010 | Keycloak itself, which only the door in front of it calls |
| `10.77.40.120` | `decision-point.osa.test` | SP-029 | Decides who may open which application, on which computer, and signs the grants |
| `10.77.40.90` | `people.osa.test` | SP-010 | The people service: accounts, roles, approvals and reviews |
| `10.77.40.100` | `cases.osa.test` | SP-031 | The case system, where an incident begins |
| `10.77.40.110` | `updates.osa.test` | SP-017 | The update server, with signed packages |
| `10.77.50.40` | `broker.osa.test` | SP-037 | OpenSSH: the jump host that records each session |
| `10.77.50.60` | `emergency.osa.test` | SP-037 | The workstation beside the safe, for emergency accounts |
| `10.77.50.70` | `platform-watch.osa.test` | SP-031 | The program that watches the monitoring itself |
| `10.77.50.80` | `policy.osa.test` | SP-017 | The policy manager: checks and signs the rules of the zones |
| `10.77.50.91` | `api-config.osa.test` | SP-030 | The program that keeps the gateway on the approved contract |
| `10.77.50.92` | `device-health.osa.test` | SP-029 | The inventory of computers, their reports, and what security operations say about them |
| `10.77.50.90` | `signin-config.osa.test` | SP-032 | The program that keeps the sign-in service as two people approved it |
| `10.77.120.1` | `outer-firewall.osa.test` | SP-016 | The same program on the outer firewall, which stands between the outside and the DMZ |
| `10.77.50.1` | `zone-firewall.osa.test` | SP-017 | The program on the firewall that loads the approved rules |
| `10.77.30.10` | `db.osa.test` | SP-057 | PostgreSQL: the records |
| `10.77.30.20` | `records.osa.test` | SP-057 | The records service, over mutual TLS |
| `10.77.30.30` | `ledger-db.osa.test` | SP-017 | PostgreSQL: the ledger, behind a firewall of its own |
| `10.77.30.40` | `store-db.osa.test` | SP-008 | PostgreSQL: the website's customers and orders |
| `10.77.30.50` | `api-db.osa.test` | SP-030 | PostgreSQL: the orders behind the API |
| `10.77.30.41` | `pictures.osa.test` | SP-008 | The pictures that customers send, apart from the website |
| `10.77.30.31` | `reports.osa.test` | SP-017 | The ledger database's neighbour, which makes the monthly reports |
| `10.77.30.60` | `plans-data.osa.test` | SP-029 | The data behind the plans, which answers one application |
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
| `10.77.20.140` | `portal.osa.test` | SP-032 | The staff portal, which keeps its tokens on the server |
| `10.77.20.141` | `records-api.osa.test` | SP-032 | The API behind the portal. A token there needs its key |
| `10.77.20.150` | `orders-api.osa.test` | SP-030 | The orders API, which answers the gateway alone |
| `10.77.20.160` | `plans.osa.test` | SP-029 | Confidential plans, which only the connector beside them reaches |
| `10.77.20.161` | `office-apps.osa.test` | SP-029 | Three smaller applications with one connector |
| `10.77.20.142` | `legacy-gateway.osa.test` | SP-032 | The gateway where people sign in to the old payroll |
| `10.77.20.130` | `enquiries.osa.test` | SP-016 | The application behind the reverse proxy |
| `10.77.20.131` | `mailbox.osa.test` | SP-016 | Everybody's mail (Postfix) |
| `10.77.70.50` | `laptop-1.osa.test` | SP-037 | A tier 2 system, reached over SSH |
| `10.77.70.51` | `laptop-2.osa.test` | SP-031 | Ana's laptop. Administrators reach it over SSH |
| `10.77.70.60` | `desktop-1.osa.test` | SP-017 | An office computer |
| `10.77.70.61` | `desktop-2.osa.test` | SP-017 | Another office computer |
| `10.77.70.80` | `counter.osa.test` | SP-026 | The till at the counter, with a card terminal beside it |
| `10.77.80.10` | `card-payments.osa.test` | SP-026 | The payment service |
| `10.77.80.20` | `vault.osa.test` | SP-026 | The token vault, the one place with card numbers |
| `10.77.80.21` | `vault-db.osa.test` | SP-026 | The vault's database, which holds them encrypted (PostgreSQL) |
| `10.77.110.10` | `controller.osa.test` | SP-040 | An old controller that speaks RSA only |
| `10.77.110.30` | `payroll-old.osa.test` | SP-032 | The old payroll, which believes any name it is given |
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
| `10.77.60.100` | `decision-log.osa.test` | SP-029 | The records of decisions and sessions, each line tied to the one before |
| `10.77.60.80` | `card-log.osa.test` | SP-026 | The card log: every record of the payment programs comes in here |
| `10.77.60.81` | `page-watch.osa.test` | SP-026 | The program that compares the payment page with its inventory of scripts |
| `10.77.60.90` | `dmz-logs.osa.test` | SP-016 | Takes the records of the DMZ's servers (Fluent Bit) |
| `10.77.90.10` | `archive.osa.test` | SP-031 | Versity S3 Gateway: the copy of the logs that nobody can delete |
| `10.77.90.20` | `backup.osa.test` | SP-008 | The copies of the website's database |
| `10.77.90.30` | `card-archive.osa.test` | SP-026 | Versity S3 Gateway: the card log's store, where a record stays for twelve months |
| `10.77.60.110` | `site-log.osa.test` | SP-074 | The log outside both sites, and the alerts |
| `10.77.90.40` | `copies.osa.test` | SP-074 | The program that keeps earlier copies of the bookings |
| `10.77.90.41` | `copy-vault.osa.test` | SP-074 | Versity S3 Gateway: the earlier copies, which nobody can delete before their time |
| `10.77.130.10` | `booking-north-a.osa.test` | SP-074 | The booking service at North, copy a |
| `10.77.130.11` | `booking-north-b.osa.test` | SP-074 | The booking service at North, copy b |
| `10.77.130.20` | `bookings-db-north-a.osa.test` | SP-074 | The bookings, first zone at North (PostgreSQL and Patroni) |
| `10.77.130.21` | `bookings-db-north-b.osa.test` | SP-074 | The bookings, second zone at North |
| `10.77.130.30` | `lease-north.osa.test` | SP-074 | Etcd: one of three that hold the lease |
| `10.77.130.40` | `keys-north.osa.test` | SP-074 | North's own copy of the key service (OpenBao) |
| `10.77.130.50` | `site-help-north.osa.test` | SP-074 | The second check at sign-in, and the count of wrong passwords |
| `10.77.140.10` | `booking-south-a.osa.test` | SP-074 | The booking service at South, copy a |
| `10.77.140.11` | `booking-south-b.osa.test` | SP-074 | The booking service at South, copy b |
| `10.77.140.20` | `bookings-db-south.osa.test` | SP-074 | The standby copy of the bookings |
| `10.77.140.30` | `lease-south.osa.test` | SP-074 | Etcd: one of three that hold the lease |
| `10.77.140.40` | `keys-south.osa.test` | SP-074 | South's own copy of the key service (OpenBao) |
| `10.77.140.50` | `site-help-south.osa.test` | SP-074 | The second check at sign-in, and the count of wrong passwords |
| `10.77.150.10` | `bookings.osa.test` | SP-074 | The director: the address that customers use (HAProxy) |
| `10.77.150.20` | `failover.osa.test` | SP-074 | Failover control |
| `10.77.150.30` | `lease-third.osa.test` | SP-074 | Etcd: one of three that hold the lease |
| `10.77.150.40` | `site-code.osa.test` | SP-074 | The program that keeps both sites as the code has them |
| `203.0.113.90` | `payment-firm.osa.test` | SP-074 | The payment firm |
| `203.0.113.71` | `check-1.osa.test` | SP-074 | An outside check, on a network of its own |
| `203.0.113.72` | `check-2.osa.test` | SP-074 | An outside check, on a second network |
| `203.0.113.73` | `check-3.osa.test` | SP-074 | An outside check, on a third network |
| `10.77.40.130` | `backup-agent.osa.test` | SP-056 | SP-056: reads the directory's database for the backup |
| `10.77.20.170` | `app-agent.osa.test` | SP-056 | SP-056: reads the applications' data, code and settings for the backup |
| `10.77.160.10` | `backup-server.osa.test` | SP-056 | The backup server of production, with its repository |
| `10.77.90.50` | `backup-vault.osa.test` | SP-056 | The vault's own program: it fetches the backups, and sends them to the clean room |
| `10.77.90.51` | `vault-store.osa.test` | SP-056 | Versity S3 Gateway: the vault's copies, which nobody can delete before their time |
| `10.77.90.52` | `vault-keys.osa.test` | SP-056 | OpenBao: the vault's own key service, which two keepers open |
| `10.77.170.1` | `clean-gate.osa.test` | SP-056 | The gate of the clean room, which sits on the firewall |
| `10.77.170.10` | `clean-db.osa.test` | SP-056 | The clean room: the directory's database, rebuilt |
| `10.77.170.20` | `clean-sign-in.osa.test` | SP-056 | The clean room: Keycloak, rebuilt |
| `10.77.170.21` | `clean-login.osa.test` | SP-056 | The clean room: the door of the sign-in service, rebuilt |
| `10.77.170.30` | `clean-leave.osa.test` | SP-056 | The clean room: the leave system, rebuilt |
| `10.77.170.31` | `clean-expenses.osa.test` | SP-056 | The clean room: the expenses system, rebuilt |
| `10.77.170.40` | `rebuild.osa.test` | SP-056 | The clean room: the pipeline that rebuilds each service |
| `10.77.60.120` | `ai-gate.osa.test` | SP-049 | The door between the monitoring platform and the AI: it checks each proposal |
| `10.77.180.10` | `ai-service.osa.test` | SP-049 | The AI service: it marks and masks what goes to a model, and checks what comes back |
| `10.77.180.11` | `ai-register.osa.test` | SP-049 | The register of what the AI may run |
| `203.0.113.95` | `model-vendor.labs.test` | SP-049 | A vendor's language model, played by a program of ours |
| `203.0.113.100` | `maker.labs.test` | SP-038 | A software maker's site, with signed updates |
| `203.0.113.101` | `feeds.labs.test` | SP-038 | The news of flaws: the records, the flaws under attack, and the scores |
| `10.77.10.90` | `web-1.osa.test` | SP-038 | The greeting on the web, first copy |
| `10.77.10.91` | `web-2.osa.test` | SP-038 | The greeting on the web, second copy |
| `10.77.10.92` | `greeting.osa.test` | SP-038 | The web filter in front of both copies |
| `10.77.20.64` | `app-1.osa.test` | SP-038 | Greets the staff at the till |
| `10.77.20.65` | `app-2.osa.test` | SP-038 | Greets the staff in the stockroom |
| `10.77.20.66` | `app-3.osa.test` | SP-038 | Greets the staff in the office |
| `10.77.20.67` | `new-1.osa.test` | SP-038 | A server that somebody started and told nobody about |
| `10.77.100.70` | `ring-1.osa.test` | SP-038 | A test system that gets every update first |
| `10.77.100.71` | `ring-2.osa.test` | SP-038 | The other test system |
| `10.77.110.70` | `press.osa.test` | SP-038 | The label press, whose maker is gone |
| `10.77.50.95` | `patch.osa.test` | SP-038 | The patch service, which checks each update and sends it out in stages |
| `10.77.60.105` | `findings.osa.test` | SP-038 | The systems, their flaws, the fix times and the exceptions |
| `10.77.60.106` | `scanner.osa.test` | SP-038 | The scanner |
| `10.77.190.1` | `containment.osa.test` | SP-036 | The isolation controls of the response team, on the firewall itself |
| `10.77.190.10` | `response-signin.osa.test` | SP-036 | The response team's own sign-in |
| `10.77.190.11` | `incident-cases.osa.test` | SP-036 | The cases, and the clock of each legal duty |
| `10.77.190.12` | `channel.osa.test` | SP-036 | The response team's messages and calls |
| `10.77.190.13` | `evidence.osa.test` | SP-036 | The evidence store, where nothing can be deleted before its time |
| `10.77.190.14` | `workspace.osa.test` | SP-036 | The machine where an analyst opens a copy of the evidence |
| `10.77.40.140` | `company-signin.osa.test` | SP-036 | The sign-in that staff use every day |
| `10.77.60.107` | `watcher.osa.test` | SP-036 | Watches three servers, and raises an alert |
| `10.77.20.68` | `dispatch.osa.test` | SP-036 | Sends out the day's deliveries. It's on the list of vital systems |
| `10.77.10.95` | `quotes.osa.test` | SP-036 | The page where customers ask for a price |
| `10.77.30.70` | `files.osa.test` | SP-036 | The files of the office |
| `203.0.113.102` | `regulator.labs.test` | SP-036 | An authority that takes reports of incidents |
| `203.0.113.103` | `status.labs.test` | SP-036 | The company's status page, at another provider |
| `10.77.200.11` | `sandbox-1.osa.test` | SP-047 | An empty sandbox, which waits for one task of an agent |
| `10.77.200.12` | `sandbox-2.osa.test` | SP-047 | The second sandbox |
| `10.77.200.13` | `sandbox-3.osa.test` | SP-047 | The third sandbox |
| `10.77.200.14` | `sandbox-4.osa.test` | SP-047 | The fourth sandbox |
| `10.77.20.71` | `sessions.osa.test` | SP-047 | The session manager of the agents, with their registry |
| `10.77.20.72` | `tool-gateway.osa.test` | SP-047 | The one way from an agent to a tool |
| `10.77.20.73` | `ticket-counter.osa.test` | SP-047 | A small helper that a developer started, with a key of their own |
| `10.77.30.75` | `tickets.osa.test` | SP-047 | The customers' tickets, with four tools for agents |
| `10.77.30.76` | `order-tool.osa.test` | SP-047 | The orders, with three tools for agents |
| `10.77.30.77` | `mail-tool.osa.test` | SP-047 | Sends mail for agents, and knows the products that staff have let in |
| `10.77.60.108` | `agent-watch.osa.test` | SP-047 | Watches the agents, and looks for those that nobody registered |
| `10.77.60.109` | `agent-log.osa.test` | SP-047 | Versity S3 Gateway: every call of an agent, where nobody can change it |
| `203.0.113.104` | `parcels.labs.test` | SP-047 | A parcel firm, with a tool for agents and a few pages |
| `10.77.30.90` | `critical-data.osa.test` | SP-062 | The company's critical data, and who may open it |
| `10.77.10.110` | `routes.osa.test` | SP-062 | The approved ways out: mail, and links for a partner |
| `10.77.60.112` | `activity-records.osa.test` | SP-062 | Versity S3 Gateway: each use of the critical data, where nobody can change it |
| `10.77.60.113` | `data-watch.osa.test` | SP-062 | Compares each person's use of the data with what the role usually does |
| `10.77.60.114` | `data-cases.osa.test` | SP-062 | The case file of Grace, Hana and June |
| `203.0.113.105` | `mailboxes.labs.test` | SP-062 | The mailboxes of others: a partner's, and private ones |

<!-- end -->

## Scenarios

A scenario is something that goes wrong in one lab, and the response to it. It starts with an attack, or with an event: a fault, a mistake or a misuse. Each side is a playbook in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the OASIS standard for security playbooks: steps with a command, a desk, and what comes next when the command works and when it fails. So the end that a playbook reaches is the result of the round.

**Every response first checks whether it fits.** Two events can raise the same alert. So one step, before anything is contained, looks for a fact that tells this event from others like it. If the fact is missing, the playbook ends with a request for help: what else it could be, and whom to ask. Knowing when to ask is a skill, for a person and for an AI agent.

```
./lab up SP-059 --with soc
./lab play                                 # the scenarios of the labs that are up
./lab play stolen-key                      # both sides at once
./lab play stolen-key attack               # the attack runs, and you defend
./lab play stolen-key defence --by-hand    # that side's steps, for a person or an AI agent to take

./lab up SP-010
./lab play leaver                          # a fault and the response, with the time to the alert, to containment and to normal work
./lab play leaver event                    # the fault happens, and you respond
./lab play leaver --without-response       # the fault alone. The proof has to fail then, or it would show nothing
./lab play leaver --with everyday          # everybody else does their usual work meanwhile, and you see what the response breaks

./lab up SP-029
./lab play many-records --story agreed     # the same act with another reason behind it, which the records hold

./lab up SP-028
./lab play emergency-by-hand --response setting-by-hand   # an event with the playbook for another one, which has to notice and ask for help
```

| | |
| --- | --- |
| `scenarios/<name>/attack.json` or `event.json`, and `defence.json` | The two playbooks. Each step names its ATT&CK technique, the Sigma rule that should find it, or the pattern's step that it tries. An event names the pattern's threats |
| `scenarios/<name>/event.sh` | What no person does at a desk, such as a feed that publishes an advisory. The steps of the lab itself run this script or `./lab cut`, and nothing else |
| `scenarios/<name>/attack-flow.json` | The attack in [Attack Flow](https://center-for-threat-informed-defense.github.io/attack-flow/), which `./lab readme` makes from `attack.json` |
| `scenarios/<name>/stories.json` | The back stories of an event, where it has some. Each says what happened and which end of the response is right |
| `casting/<name>.json` | A script for the other people on stage. It names acts, and the `guide.json` of each lab says what an act is for each person there |
| `scenarios/<name>/stage.sh` | Sets the lab up for a round, and leaves it whole afterwards |
| `~/.osa-labs/evidence/plays.jsonl` | Every step of every round, with its time and its exit code. What each command printed is in `plays/` beside it |

Each scenario below was played twice by its script, with the response and without it. With it, every proof has to hold. Without it, at least one has to fail. `python3 base/plays.py` writes the results of your own machine's last rounds into each lab's `plays.json`, and `./lab readme` puts them here.

<!-- plays -->

| Lab | Scenario | Back story | With the response | Without it | Last played |
| --- | --- | --- | --- | --- | --- |
| [SP-008](labs/SP-008/) | `odd-file` |  | 3 of 3 proofs held (alert 2 s, contained 2 s, normal work 3 s) | 2 of 3 proofs held | 2026-12-31 |
| [SP-010](labs/SP-010/) | `leaver` |  | 3 of 3 proofs held (alert 19 s, contained 20 s, normal work 25 s) | 2 of 3 proofs held | 2026-12-31 |
| [SP-010](labs/SP-010/) | `partner-nobody-asked-for` |  | 2 of 2 proofs held (alert 6 s, contained 8 s, normal work 11 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-016](labs/SP-016/) | `resolver-stops` |  | 2 of 2 proofs held (alert 22 s, contained 24 s, normal work 29 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-017](labs/SP-017/) | `path-by-hand` |  | 2 of 2 proofs held (alert 5 s, contained 7 s, normal work 8 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-026](labs/SP-026/) | `card-in-a-log` |  | 1 of 1 proofs held (alert 1 s, contained 25 s, normal work 26 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-028](labs/SP-028/) | `emergency-by-hand` |  | 2 of 2 proofs held (alert 38 s, normal work 98 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-028](labs/SP-028/) | `setting-by-hand` |  | 2 of 2 proofs held (alert 69 s, contained 78 s, normal work 131 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-029](labs/SP-029/) | `many-records` | `unannounced` | 2 of 2 proofs held (alert 3 s, contained 14 s, normal work 16 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-029](labs/SP-029/) | `many-records` | `agreed` | 1 of 1 proofs held (alert 2 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-030](labs/SP-030/) | `app-counts` |  | 2 of 2 proofs held (alert 5 s, contained 6 s, normal work 8 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-031](labs/SP-031/) | `silent-path` |  | 2 of 2 proofs held (alert 108 s, contained 109 s, normal work 217 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-031](labs/SP-031/) | `silent-server` |  | 2 of 2 proofs held (alert 56 s, contained 58 s, normal work 63 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-032](labs/SP-032/) | `scope-too-wide` |  | 1 of 1 proofs held (alert 4 s, contained 11 s, normal work 11 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-036](labs/SP-036/) | `lawyer-not-told` |  | 2 of 2 proofs held (alert 62 s, contained 67 s, normal work 73 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-036](labs/SP-036/) | `restarted-too-soon` |  | 2 of 2 proofs held (alert 0 s, contained 5 s, normal work 18 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-036](labs/SP-036/) | `vital-server` |  | 2 of 2 proofs held (alert 7 s, normal work 16 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-037](labs/SP-037/) | `admin-by-hand` |  | 2 of 2 proofs held (alert 18 s, contained 20 s, normal work 27 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-038](labs/SP-038/) | `flaw-under-attack` |  | 2 of 2 proofs held (alert 8 s, contained 11 s, normal work 41 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-038](labs/SP-038/) | `forgotten-system` |  | 2 of 2 proofs held (alert 6 s, contained 8 s, normal work 9 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-038](labs/SP-038/) | `update-breaks` |  | 2 of 2 proofs held (alert 2 s, contained 7 s, normal work 37 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-040](labs/SP-040/) | `signature-missing` |  | 2 of 2 proofs held (alert 2 s, contained 3 s, normal work 4 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-047](labs/SP-047/) | `nobody-registered` |  | 2 of 2 proofs held (alert 17 s, contained 19 s, normal work 23 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-047](labs/SP-047/) | `orders-in-a-ticket` |  | 2 of 2 proofs held (alert 2 s, contained 5 s, normal work 8 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-047](labs/SP-047/) | `tool-changed` |  | 1 of 1 proofs held (alert 1 s, contained 3 s, normal work 6 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-049](labs/SP-049/) | `ai-away` |  | 2 of 2 proofs held (alert 18 s, contained 31 s, normal work 142 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-056](labs/SP-056/) | `copies-deleted` |  | 2 of 2 proofs held (alert 21 s, contained 30 s, normal work 58 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-057](labs/SP-057/) | `certificate-not-renewed` |  | 1 of 1 proofs held (alert 65 s, contained 67 s, normal work 80 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-058](labs/SP-058/) | `component-flaw` |  | 2 of 2 proofs held (alert 1 s, contained 4 s, normal work 21 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-059](labs/SP-059/) | `stolen-key` |  | 1 of 1 proofs held | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `file-to-a-private-address` | `to-finish-at-home` | 1 of 1 proofs held (alert 2 s, contained 2 s, normal work 9 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `file-to-a-private-address` | `wrong-name` | 1 of 1 proofs held (alert 2 s, contained 2 s, normal work 9 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `file-to-a-private-address` | `next-job` | 1 of 1 proofs held (alert 1 s, contained 1 s, normal work 8 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `leaver-with-many-copies` | `handover` | 1 of 1 proofs held (alert 2 s, normal work 13 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `leaver-with-many-copies` | `next-job` | 2 of 2 proofs held (alert 2 s, contained 16 s, normal work 17 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `leaver-with-many-copies` | `owner` | 1 of 1 proofs held (alert 2 s, normal work 14 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `partner-link-still-open` |  | 2 of 2 proofs held (alert 60 s, contained 63 s, normal work 66 s) | 0 of 2 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `record-under-attack` | `yearly-test` | 1 of 1 proofs held (alert 2 s, normal work 10 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `record-under-attack` | `favour` | 2 of 2 proofs held (alert 2 s, contained 10 s, normal work 11 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-062](labs/SP-062/) | `record-under-attack` | `own-investigation` | 2 of 2 proofs held (alert 3 s, contained 11 s, normal work 12 s) | 0 of 1 proofs held | 2026-12-31 |
| [SP-071](labs/SP-071/) | `path-by-mistake` |  | 2 of 2 proofs held (alert 8 s, contained 13 s, normal work 15 s) | 1 of 2 proofs held | 2026-12-31 |
| [SP-074](labs/SP-074/) | `site-cut-off` |  | 4 of 4 proofs held (alert 11 s, contained 24 s, normal work 57 s) | 0 of 4 proofs held | 2026-12-31 |

<!-- end -->

A step goes the same way as the words of an invited player, below, with the same limits.

Write `__round_begins__:value` in a command to get the time at which the round began. Use it in each wait for an alert and in each proof that reads a record, so that they count this round alone.

`./lab play stolen-key defence --soarca <address>` prints the playbook for [SOARCA](https://github.com/COSSAS/SOARCA), an open-source runner. It signs in over SSH at each desk, with a key that you invite: put the private keys in SOARCA's key folder as `omar`, `mei` and `lea`. SOARCA 1.2.0 ends a run at the first step that fails, so give it the defence, and let `./lab play stolen-key attack` play the other side. We ran it that way on 28 December 2026, and all eight steps passed.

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

What to know:

- SP-059 runs a Kubernetes cluster in containers, and the cluster's three machines have every right on the machine underneath. Use a virtual machine that you can throw away.
- While a lab is up, your own `docker pull` can't look up names. `./lab up` and `./lab install` open the lookups while they fetch images. `./lab down` takes the box away.
- `./lab stop` stops everything at once. Nothing is deleted, and `./lab up` starts it again.
- After a restart of the machine, run `./lab up` with your labs again. The firewall waits for that, and until then nothing passes from one zone to another.
- A lab stops by itself 12 hours after `./lab up`. `./lab lease 24` gives it 24 hours from now.
- During a round the rule on the machine is looked at every ten seconds. If it's missing and can't be loaded again, everything in the lab stops.
- The box adds two services (`osa-box` and `osa-lease`) and a setting for Docker's own service. `./lab down` removes them.
- Events and attacks are fixed scripts, and the data is made up. Keep your own keys and accounts off the machine.
- An agent may take a defender's desk ([AGENTS.md](AGENTS.md)). The labs have no seat for an agent on the attacking side.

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
- A check that expects a refusal should have a control: the same request from a caller who may make it. If the control fails, so does the check. `results.json` records it as `control`. In some older checks another check of the same step shows the allowed request, and a few still need one.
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
| `labs/SP-NNN/scenarios/` | An attack or an event, and the response, as playbooks |
| `labs/SP-NNN/about.json`, `guide.json` | What it builds and requires, and its personas, entry points and exercises |
| `labs/SP-NNN/results.json` | The last run: date, versions and every check |
| `together.json` | Runs in which several labs passed all their checks side by side |
| `memory.json` | What each lab has in memory, alone and beside the others. `base/alone.sh` and `python3 base/guide.py memory` measure it on a VM |
| `COMPANY.md` | What the company does, what has to keep running and who decides. Everybody reads it first |
| `RULES.md` | How people there decide: when to act, whom to ask and who may change what |
| `people.json` | The personas that all labs share, and what each of them knows |
| `parts.json` | The products, with what each does in the labs. For each kind of part in the patterns: the real software that a lab runs for it, a stand-in, or an exercise for people. `python3 coverage.py <path to osa-data>` counts how much of each pattern that covers |

`./lab readme` writes each lab's README, and the tables on this page, from these files. A check on GitHub fails when one is out of step.

[Pattern Labs](https://www.opensecurityarchitecture.org/foundations/pattern-labs/) explains how to read the results and how we make a lab.

## Contributing

New detections, checks, events and playbooks are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what to send with each, and the terms you agree to when you sign off a commit. You keep your copyright.

## Licence

| What | Licence |
| --- | --- |
| The playbooks: every JSON file in `labs/*/scenarios/`, the scripts in `casting/`, and the scenario sections of each lab's README | [CC BY-SA 4.0](LICENSE-PLAYBOOKS) |
| The code, the lab setups, the tests and everything else in this repository | [Apache 2.0](LICENSE) |
| [The patterns](https://github.com/opensecurityarchitecture/osa-data) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| The software that a lab downloads, such as Kubernetes, Wazuh and Kali Linux | Its own licence and its own trademarks |

You can use the playbooks at work and in products, and change them for use inside your company. When you publish them, credit Open Security Architecture, and put your changed versions under the same licence. Each playbook carries this in its `markings`.

The playbooks moved from Apache 2.0 to CC BY-SA 4.0 on 30 December 2026. A copy from before that day keeps Apache 2.0.
