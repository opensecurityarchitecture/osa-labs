<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-059 Container Platform

A Kubernetes cluster of three machines with two made-up teams: a shop, and a records service that only the shop's orders service may read.

It builds [SP-059 Container Platform](https://www.opensecurityarchitecture.org/patterns/sp-059/) with Kubernetes, Calico, Istio, Kyverno, Flux, Falco, cosign and PostgreSQL.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 8 GB of memory and 30 GB of free disk. The first run downloads about 1.8 GB. In our last run the VM used 3.7 GB at rest and at most 4.0 GB during the checks. Beside labs that are already up, this one adds 2.7 GB.

```
./lab install SP-059
./lab up SP-059            # or: ./lab up SP-059 --with soc
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Ana Cody | Developer | `./lab as ana` | Read the shop team's workloads and logs. Changes go through Git |
| Ravi Fyles | Developer | `./lab as ravi` | Read the records team's workloads and logs. Changes go through Git |
| Mei Decker | Platform Engineer | `./lab as mei` | Administer the whole cluster |
| Omar Vigil | Security Operations | `./lab as omar` | Read every team's workloads, and change a pod's labels to isolate it |
| Kit Probert | Penetration Tester | `./lab as kit` | Start from a breach: Kit holds a stolen credential of the shop's orders service, and tests how far it reaches |
| Lea Byers | Customer | `./lab as lea` | Open the shop's page |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The shop | `https://shop.osa.test:<port>/` | The single way in from outside. It shows a page of the web service, which asks the orders service, which asks the records team |
| The internet | `https://shop.osa.test:30443/` | Kit's workstation, with a dozen of Kali's tools. It stands in the external network zone and reaches the shop's entrance |
| The cluster | `https://127.0.0.1:6443` | The Kubernetes API. Each person signs in as themselves, and Kit with the stolen key |
| The registry | `localhost:5001` | Holds the signed images, and the releases that Flux brings into the cluster. No password |
| The virtual SOC | `https://localhost:8443` | The SIEM's console, for a lab started with `--with soc`. The user is admin, and `./lab guide` shows how to read the password |
| Falco's events | `~/.osa-labs/evidence/events/falco.jsonl` | What programs do inside the containers |
| Kubernetes audit log | `~/.osa-labs/evidence/audit/audit.log` | Who asked the cluster for what |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as lea` | A page with 25 records, so the whole chain works |
| `./lab as ana get pods` | The shop's pods |
| `./lab as ana -n team-records get pods` | A refusal. Each team sees its own workloads |
| `./lab as ana scale deploy web --replicas=5` | A refusal. A change goes through Git |
| `./lab as mei scale deploy web --replicas=5` | It works, and Flux puts the old number back within a minute. The virtual SOC finds the change |
| `./lab as mei set image deploy/web app=osa-registry:5000/lab/unsigned:1.0` | A refusal, even for the administrator: every image needs a signature |
| `./lab as kit -n team-records get secrets` | A refusal. The virtual SOC finds the attempt |
| `./lab kali nmap -Pn -n -p 22,443,2379,6443,10250,30443 shop.osa.test` | One open port, the shop's entrance. The first run makes the workstation, which takes a few minutes |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Calico](https://github.com/projectcalico/calico) | Network policies in the cluster | Apache-2.0 |
| conntrack | Cuts the open connections of an isolated workload | part of Linux |
| [Cosign](https://github.com/sigstore/cosign) | Signs releases and checks the signatures | Apache-2.0 |
| [Distribution registry](https://github.com/distribution/distribution) | Container image registry | Apache-2.0 |
| [Falco](https://github.com/falcosecurity/falco) | Reports suspicious behaviour inside containers | Apache-2.0 |
| [Flux](https://github.com/fluxcd/flux2) | Applies the cluster's approved configuration from Git | Apache-2.0 |
| [Istio](https://github.com/istio/istio) | Service mesh and cluster entrance, with mutual TLS and access rules | Apache-2.0 |
| [Kubernetes in kind](https://github.com/kubernetes-sigs/kind) | Container platform | Apache-2.0 |
| [Kyverno](https://github.com/kyverno/kyverno) | Admission rules in the cluster, such as signed images only | Apache-2.0 |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL |
| [Wazuh](https://github.com/wazuh/wazuh) | SIEM: collects the records and searches them with detection rules | AGPL-3.0 for the engine, GPL-2.0 for the rest |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Users | `cluster.osa.test` | 6443 | The teams ask the cluster's API, each person with an account of their own |
| Administration | `cluster.osa.test` | 6443 | The platform team runs the cluster through the same API |
| Security | `cluster.osa.test` | 6443 | Security operations look at the workloads, and isolate one |
| Outside | `shop.osa.test` | 30443 | Customers, and whoever attacks from the internet, reach the shop's entrance |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.10.10` | `shop.osa.test` | Istio's entrance to the cluster |
| `10.77.20.10` | `cluster.osa.test` | The control plane of SP-059's cluster, with its API |

## Attacks and detections

`./lab up SP-059 --with soc` adds [the virtual SOC](../../soc/). `./lab detect` runs each attack and measures the time to detection.

| Detection rule | Log source | Folder in `detections/` |
| --- | --- | --- |
| Workload changed by hand | The cluster's audit log | `change-outside-git` |
| Command run in a container through the cluster | The cluster's audit log | `command-in-a-container` |
| Workload asks for a secret and is refused | The cluster's audit log | `secret-refused` |
| Shell opened in a running workload | Falco's events | `shell-in-a-workload` |

## Scenario: stolen-key

Kit broke into the shop's orders service and took the key of its account. Kit tries that key on the cluster, and then reads the records from inside the service. Omar sees that a workload asked for a secret, isolates it and keeps the evidence. Mei cuts its open connections and replaces its key. The shop stays open.

`./lab play stolen-key` plays both sides at once. Start the lab with `./lab up SP-059 --with soc` first, without SP-031, which loads its own detection rules. Name one side, `attack` or `defence`, to play the other yourself. Add `--by-hand` to read the steps with their commands.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 1 of 1 proofs held | 0 of 1 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`attack.json`](scenarios/stolen-key/attack.json) and [`defence.json`](scenarios/stolen-key/defence.json). [`attack-flow.json`](scenarios/stolen-key/attack-flow.json) is the attack as a story, for the [Attack Flow Builder](https://center-for-threat-informed-defense.github.io/attack-flow/ui/).

| Step of the attack | Persona and location | Purpose | ATT&CK technique |
| --- | --- | --- | --- |
| See what the stolen key may do | `kit` | Every account may ask this about itself. The answer shows Kit where to try next | [T1613](https://attack.mitre.org/techniques/T1613/) Container and Resource Discovery |
| Ask for the records team's secrets | `kit` | The password of the customer database is one of them | [T1552.007](https://attack.mitre.org/techniques/T1552/007/) Container API |
| Start a command in the records service | `kit` | From in there, Kit could read the password from its file | [T1609](https://attack.mitre.org/techniques/T1609/) Container Administration Command |
| Start a container of Kit's own | `kit` | It would stay when the orders service is cleaned up | [T1610](https://attack.mitre.org/techniques/T1610/) Deploy Container |
| Make the stolen key an administrator | `kit` | Kit asks the cluster to bind the account to its highest role | [T1098.006](https://attack.mitre.org/techniques/T1098/006/) Additional Container Cluster Roles |
| Read the records as the orders service does | `kit`, the breached service | The orders service may call the records service, so Kit can too, from inside it. Kit goes on for three minutes, or until three calls in a row fail | [T1213](https://attack.mitre.org/techniques/T1213/) Data from Information Repositories |
| Try the stolen key again | `kit` | Out of the service, Kit still has the key. This step fails when the cluster no longer knows it | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |

Possible outcomes of the attack:

- Kit has the records team's secrets. Check the roles of the workload accounts
- Kit is inside the records service. Check who may start commands in a pod
- Kit has a container of its own. Check what a workload account may create
- Kit is administrator of the cluster. Check who may bind roles
- Kit read the records for three minutes, and nobody stopped it. The alert came too late, or nobody acted on it
- Kit is out of the service, and the stolen key still works. The service was isolated, and its key wasn't replaced
- Kit is shut out. The service is isolated and its key is replaced

| Step of the defence | Persona and location | Purpose | Pattern step |
| --- | --- | --- | --- |
| Wait for the alert | `omar`, the virtual SOC | Our workloads never ask for a secret of another team, so one request is enough | Events and the audit log reach the SOC, and an alert comes |
| Find the workload behind the account | `omar` | The alert names the account orders. This lists the pods that run with it | Find the workload first, This step says whether the playbook fits. If it doesn't, ask for help |
| Keep what the pod shows now | `omar` | Its description and its log go into the evidence of this run, before anything changes | Copy the evidence |
| Isolate the pod | `omar` | Without its label no rule lets the pod call anybody, and the cluster starts a clean one in its place | Labels removed, connections cut |
| Cut the connections that are open | `mei` | A network rule judges new connections only. The proxies keep a connection to the records service open and send each new request through it, so the pod can go on reading until the machine's network agent drops that connection | Labels removed, connections cut |
| Replace the stolen key | `mei` | The cluster forgets every key of an account that is deleted. Flux makes the account again from Git, and the old keys stay dead. The clean copy of the service started with an old key too, so it starts again with a new one | The old key is refused |
| Open the shop as a customer | `lea` | The shop should show its 25 records again, from the clean pod | The shop answers |
| Check that the account behind the key is a new one | `mei` | Kubernetes made it in this round. The stolen key belongs to the account before it, and that one is gone | The old key is refused, This step shows whether the response worked |
| Remove the isolated pod | `mei` | The evidence is kept, so the breached pod can go | A clean copy has taken over |

Possible outcomes of the defence:

- No alert came. Look in the audit log for the account orders, and mend the rule
- Ask for help: this playbook doesn't fit. No pod of ours runs with this account, so somebody uses its key from elsewhere. Isolating a pod wouldn't stop them. Ask the platform team to end the key itself
- Call the service owner. A step failed, so people decide what comes next
- The breach is closed and the shop is open. Tell the service owner, and look for how Kit got in

## Together with SP-057

`./lab up SP-057 SP-059` puts both on one network. The key that encrypts the cluster's database is then wrapped by SP-057's key service, and never stands on the cluster's own machine. The machine signs in to the key service with a certificate, whose key the lab keeps in a file. In production, keep that key in the machine's TPM.

The last run was on 2026-12-30: 9 of 9 checks passed.

| Control | Checks |
| --- | --- |
| The key stays in the key service | The cluster's machine can use the key and can't read it. Nor can it reach the identity service's signing keys. The machine's settings hold no key for the database |
| The key service records its use | Each time the cluster starts, the key service writes down that it unwrapped the key |
| The key service goes down | A cluster that is running carries on. And so do the services in it. After its next restart the cluster can read no secret. A key service that has started and isn't open yet changes nothing. When two custodians have opened it, the cluster reads its secrets again |

## Test coverage

The last run was on 2026-12-31: 38 of 38 checks passed. Of the pattern's 15 steps, 11 are tested in full and 4 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Build a hardened platform | in full |  |
| Separate each team's workloads | in full |  |
| Change an application | in full |  |
| Request the deployment | in full |  |
| Reject unsafe workloads | in full |  |
| Encrypt the cluster database | in full |  |
| Place workloads by sensitivity | in full |  |
| Admit outside requests | in part | Blocking an injection attack, which needs a web application firewall |
| Call another service | in full |  |
| Fetch a secret | in part | The exchange for a cloud role, and a token that expires |
| Send events and alerts | in full |  |
| Check the cluster's settings | in full |  |
| Upgrade and replace machines | in full |  |
| Isolate the compromised workload | in part | A copy of memory and disk |
| Rebuild the cluster from code | in part | Restoring a data volume from a backup |

## Notes

- Kubernetes adds network policies together. A deny-all policy isolates nothing while another policy allows the traffic. The test for "Isolate the compromised workload" shows it, and then shows what works: remove the labels that the allow policies match, and cut the connections already open.
- All three machines share one kernel, because they are containers. Falco therefore reports each event three times.
- Kubernetes merges repeated events and drops some of them. On a cluster that has run for a day, look for Flux's repairs in the log of its controller, as the test does.
- The key for the cluster's database is a file on the machine. `./lab up SP-057 SP-059` keeps it in a key service instead.
