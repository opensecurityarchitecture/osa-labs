# OSA labs

Each lab builds one pattern of [Open Security Architecture](https://www.opensecurityarchitecture.org) on a Linux VM, and tests it. You can change it, attack it, break it and fix it, inside a closed network with made-up people and data.

The labs run open-source products such as Kubernetes, Keycloak, nginx, Squid and Wazuh. Small programs of our own fill the gaps, and stubs answer for the outside world, such as a bank or a supplier.

## Start

Use a VM that you can throw away, with Ubuntu 24.04 on x86-64, an account with sudo, and SSH as its only open port.

```
git clone https://github.com/opensecurityarchitecture/osa-labs && cd osa-labs
./lab install SP-057   # tools and images, each checked against its pinned SHA-256
./lab up SP-057        # build it, in half a minute
./lab guide            # who works here, and what to try
./lab test             # run every check
./lab down             # remove the lab and its keys. The downloads stay
```

`./lab help` lists every command.

| To | Do this |
| --- | --- |
| Validate a pattern | Change a setting, run `./lab test` and see which checks fail |
| Refine a design | Swap a product, a rule or a connection, then `./lab up` and `./lab test` again |
| Learn a product | Pick a lab that runs it, and read its settings beside the running product |
| Practise a response | `./lab play`, alone, as a team or with an AI agent that follows [AGENTS.md](AGENTS.md) |
| Test your detection | `./lab up SP-059 --with soc`, then `./lab detect`, with [the virtual SOC](soc/) |
| Try an attack by hand | `./lab kali` adds a [Kali Linux workstation](base/#tools-to-add) |

## Labs

<!-- labs -->

| Lab | Products | Checks passed | Scenarios | VM memory |
| --- | --- | --- | --- | --- |
| [SP-008 Public Web Server](labs/SP-008/) | nginx, PostgreSQL, OpenBao, SPIRE, Gitea, cosign, Trivy | 80 of 80 | 1 | 4 GB |
| [SP-010 Identity Management](labs/SP-010/) | Keycloak, PostgreSQL, nginx, SPIRE | 67 of 67 | 2 | 4 GB |
| [SP-016 DMZ Module](labs/SP-016/) | nftables, ModSecurity, OWASP Core Rule Set, nginx, Postfix, Squid, Unbound, Fluent Bit, SPIRE, Gitea | 54 of 54 | 1 | 4 GB |
| [SP-017 Network Zones and Segmentation](labs/SP-017/) | nftables, Gitea, SPIRE, PostgreSQL | 53 of 53 | 1 | 4 GB |
| [SP-026 PCI Full Environment](labs/SP-026/) | OpenBao, PostgreSQL, Versity S3 Gateway, SPIRE, nftables | 35 of 35 | 1 | 4 GB |
| [SP-028 Secure DevOps Pipeline](labs/SP-028/) | Gitea, OpenBao, SPIRE, cosign, nginx | 53 of 53 | 2 | 4 GB |
| [SP-029 Zero Trust Architecture](labs/SP-029/) | Keycloak, Gitea, SPIRE, nftables | 78 of 78 | 1 | 6 GB |
| [SP-030 API Security](labs/SP-030/) | nginx, Squid, PostgreSQL, Keycloak, Gitea, SPIRE | 71 of 71 | 1 | 6 GB |
| [SP-031 Security Monitoring and Response](labs/SP-031/) | Wazuh, Fluent Bit, Versity S3 Gateway, Gitea, SPIRE, OpenSSH | 56 of 56 | 2 | 12 GB |
| [SP-032 Modern Authentication](labs/SP-032/) | Keycloak, Gitea, nginx, SPIRE | 70 of 70 | 1 | 6 GB |
| [SP-036 Incident Response](labs/SP-036/) | The Sleuth Kit, Versity S3 Gateway, nftables | 37 of 37 | 3 | 2 GB |
| [SP-037 Privileged User Management](labs/SP-037/) | OpenSSH, OpenBao, SPIRE | 52 of 52 | 1 | 4 GB |
| [SP-038 Vulnerability Management and Patching](labs/SP-038/) | Alpine's apk, SPIRE | 39 of 39 | 3 | 2 GB |
| [SP-040 Post-Quantum Cryptography and Quantum Readiness](labs/SP-040/) | OpenSSL, nginx | 34 of 34 | 1 | 2 GB |
| [SP-047 Secure Agentic AI Frameworks](labs/SP-047/) | Open Policy Agent, Versity S3 Gateway | 58 of 58 | 3 | 2 GB |
| [SP-049 AI in Security Operations](labs/SP-049/) | llama.cpp, Gemma, Wazuh, Versity S3 Gateway, SPIRE | 62 of 62 | 1 | 14 GB |
| [SP-056 Backup and Recovery Vault](labs/SP-056/) | restic, ClamAV, OpenBao, Versity S3 Gateway, Keycloak, PostgreSQL, nftables | 52 of 52 | 1 | 6 GB |
| [SP-057 Workload Identity and Secrets](labs/SP-057/) | OpenBao, SPIRE, PostgreSQL | 30 of 30 | 1 | 4 GB |
| [SP-058 Software Supply Chain](labs/SP-058/) | Gitea, OpenBao, SPIRE, cosign, Trivy, nginx | 33 of 33 | 1 | 4 GB |
| [SP-059 Container Platform](labs/SP-059/) | Kubernetes, Calico, Istio, Kyverno, Flux, Falco, cosign, PostgreSQL | 38 of 38 | 1 | 8 GB |
| [SP-062 Data Loss and Insider Risk](labs/SP-062/) | Versity S3 Gateway | 59 of 59 | 4 | 2 GB |
| [SP-071 Critical Role Separation](labs/SP-071/) | Gitea, OpenBao, SPIRE, nginx | 36 of 36 | 1 | 4 GB |
| [SP-074 High Availability and Disaster Recovery](labs/SP-074/) | PostgreSQL, Patroni, etcd, HAProxy, OpenBao, Versity S3 Gateway, nftables | 71 of 71 | 1 | 4 GB |

<!-- end -->

`up` also starts the labs that a lab builds on, and the memory includes them. Each lab's README has its people, exercises, products, addresses, scenarios and results, and says which parts of the pattern still wait for a test.

## Play a scenario

Something goes wrong in a lab, and somebody responds. Take the response yourself, or watch both sides run by script.

```
./lab up SP-010
./lab play                            # the scenarios of the labs that are up
./lab play leaver                     # the event and the response, with the times
./lab play leaver event               # the event alone, and you respond
./lab play leaver defence --by-hand   # the playbook for the response, to follow step by step
```

Begin with [COMPANY.md](COMPANY.md), which says what the company does, and [RULES.md](RULES.md), which says how people there decide. Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard. [More about scenarios](casting/), and how to invite other players.

## The box

What runs in a lab stays in the lab. The box is built so that somebody who controls a container finds no way to the internet, to your own network or to the machine underneath. `./lab box` tries to get out, and a short version of it runs before each round. [How the box works](base/#the-box).

- SP-059 runs a Kubernetes cluster whose machines have every right on the VM. That's one reason to use a VM that you can throw away.
- `./lab stop` stops everything at once and keeps it. A lab also stops by itself after 12 hours, and `./lab lease 24` gives it 24 hours from now.
- While a lab is up, your own `docker pull` can't look up names. `./lab down` takes the box away.
- Keep your own keys and accounts off the VM.

## Combine labs

```
./lab install SP-058 SP-059
./lab up SP-058 SP-059
./lab test
```

All labs share one network, one set of people and one set of services. [How they fit together](base/) shows which ones we tested side by side, the memory to plan for, and the network.

## Contributing

New detections, checks, events and playbooks are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what to send, how the tests work and what each file holds. You keep your copyright. [Pattern Labs](https://www.opensecurityarchitecture.org/foundations/pattern-labs/) explains how to read the results and how we make a lab.

## Licence

| What | Licence |
| --- | --- |
| The playbooks: every JSON file in `labs/*/scenarios/`, the scripts in `casting/`, and the scenario sections of each lab's README | [CC BY-SA 4.0](LICENSE-PLAYBOOKS) |
| The code, the lab setups, the tests and everything else in this repository | [Apache 2.0](LICENSE) |
| [The patterns](https://github.com/opensecurityarchitecture/osa-data) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| The software that a lab downloads, such as Kubernetes, Wazuh and Kali Linux | Its own licence and its own trademarks |

You can use the playbooks at work and in products, and change them for use inside your company. When you publish them, credit Open Security Architecture, and put your changed versions under the same licence. Each playbook carries this in its `markings`.

The playbooks moved from Apache 2.0 to CC BY-SA 4.0 on 30 December 2026. A copy from before that day keeps Apache 2.0.
