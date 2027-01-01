<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-057 Workload Identity and Secrets

Two services without a stored password: a job that reads customer records, and the service that holds them. Each proves who it is with an identity that lasts five minutes, and the database account lasts as long.

It builds [SP-057 Workload Identity and Secrets](https://www.opensecurityarchitecture.org/patterns/sp-057/) with OpenBao, SPIRE and PostgreSQL.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 5 GB of free disk. The first run downloads about 350 MB. In our last run the VM used 1.0 GB at rest and at most 1.1 GB during the checks. Beside labs that are already up, this one adds 0.2 GB.

```
./lab install SP-057
./lab up SP-057
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Required by

These labs require this one, and `./lab up` starts it for them:

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-008 Public Web Server](../SP-008/) | image `osa-service:lab`, SPIFFE identities for `shopfront`, `deployer` | The key service hands out the website's database accounts and keeps the secret behind its sessions. SPIRE issues the identities of the website and the deployer |
| [SP-010 Identity Management](../SP-010/) | image `osa-service:lab`, SPIFFE identities for `people`, `hr`, `leave`, `expenses` | SPIRE issues the identities of the people service and the applications, which sign in to each other with them. The lab's certificate authority signs the certificates of the sign-in service |
| [SP-016 DMZ Module](../SP-016/) | SPIFFE identities for `outer-firewall` | The lab's certificate authority, and SPIRE for the program on the outer firewall |
| [SP-017 Network Zones and Segmentation](../SP-017/) | image `osa-service:lab`, SPIFFE identities for `policy`, `zone-firewall`, `flow-records`, `ledger`, `ledger-db-guard` | SPIRE issues the identities of the policy manager, the firewall's program, the records and the ledger. The lab's certificate authority signs the certificates of the servers and the people |
| [SP-026 PCI Full Environment](../SP-026/) | `keys.osa.test:8200`, SPIFFE identities for `checkout`, `counter`, `card-payments`, `vault`, `card-log`, `page-watch` | The key service stands in for the hardware module: its keys can't be taken out, and two custodians set them up. SPIRE issues the identities of the payment programs |
| [SP-028 Secure DevOps Pipeline](../SP-028/) | `keys.osa.test:8200`, SPIFFE identities for `gate`, `tokens`, `production`, `archive` | OpenBao's transit engine signs the statement that each job gets from the token service. SPIRE issues the identities of the lab's services |
| [SP-029 Zero Trust Architecture](../SP-029/) | SPIFFE identities for `access-gateway`, `decision-point`, `device-health`, `plans`, `office-apps`, `plans-data`, `decision-log` | SPIRE issues the identities of the programs. The lab's certificate authority signs the rest |
| [SP-030 API Security](../SP-030/) | SPIFFE identities for `api`, `orders-api`, `api-config` | SPIRE issues the identities of the gateway, the service and the program that keeps the contract. The lab's certificate authority signs the rest |
| [SP-031 Security Monitoring and Response](../SP-031/) | image `osa-service:lab`, SPIFFE identities for `laptop-2`, `billing`, `arrivals`, `console`, `automation`, `isolation`, `rules-pipeline`, `cases`, `platform-watch` | SPIRE issues the identities of the platform's programs. The lab's certificate authority signs the certificates of the log agents, the collector and the archive |
| [SP-032 Modern Authentication](../SP-032/) | SPIFFE identities for `portal`, `records-api`, `legacy-gateway`, `payroll-old`, `signin-config` | SPIRE issues the identities of the portal, the API, the gateway and the old payroll. The lab's certificate authority signs people's certificates |
| [SP-037 Privileged User Management](../SP-037/) | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `access`, `broker`, `recordings` | OpenBao signs an SSH certificate for each session, in a namespace of its own with one signing key per tier. SPIRE issues the identities of the request service, the broker and the recording store |
| [SP-038 Vulnerability Management and Patching](../SP-038/) | image `osa-service:lab`, SPIFFE identities for `patch`, `findings`, `scanner`, `greeting`, `web-1`, `web-2`, `app-1`, `app-2`, `app-3`, `ring-1`, `ring-2` | SPIRE issues the identities of the patch service, the findings platform, the scanner, the filter and every system. The lab's certificate authority signs the rest |
| [SP-049 AI in Security Operations](../SP-049/) | SPIFFE identities for `ai-gate`, `ai-service`, `ai-register` | SPIRE issues the identities of the gateway, the service and the register of approved versions |
| [SP-058 Software Supply Chain](../SP-058/) | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `intake`, `release-signer`, `till` | OpenBao's transit engine signs each release with a key that never leaves it. SPIRE issues the identities of the intake, the signer and the till |
| [SP-071 Critical Role Separation](../SP-071/) | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `critical-actions`, `oversight` | The gate stands in front of SP-057's OpenBao: its rules, roles and leases change through one approved workflow. SPIRE issues the identities of that workflow and of the oversight zone |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Mei Decker | Platform Engineer | `./lab as mei` | Administer the area of the key service where workloads get their passwords, its rules included. Changing the root key or a signing key takes two custodians |
| Nia Locke | Key Custodian | `./lab as nia` | Unseal the key service after a restart, together with a second custodian. Nia's share of the key is in `/part` |
| Sol Keyes | Key Custodian | `./lab as sol` | Unseal the key service after a restart, together with a second custodian. Sol's share of the key is in `/part` |
| Omar Vigil | Security Operations | `./lab as omar` | Revoke an identity, and every password that it was given |
| Ravi Fyles | Developer | `./lab as ravi` | List the passwords that exist. The records service can read them, and Ravi can't |
| Kit Probert | Penetration Tester | `./lab as kit` | Start from a breach: Kit controls a container in the Applications zone, and tries to impersonate a service |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The key service | `https://keys.osa.test:8200` | OpenBao, from the administration zone. Each person signs in with a certificate |
| The orders job | `orders.osa.test` | Asks for the records every five seconds, and prints what it gets |
| The records service | `https://records.osa.test:8443` | Answers callers with an identity from the lab, from the applications zone |
| The identity service | `identity.osa.test:8081` | SPIRE. The command lists each workload that may have an identity |
| Workload register | `~/.osa-labs/sp-057/register.json` | Each workload with its owner, its purpose and its review date |
| Records service access log | `~/.osa-labs/evidence/sp-057/calls.jsonl` | Who called, from which address, and the answer |
| Key service audit log | `~/.osa-labs/evidence/keys/audit.log` | Each sign-in and each use of a key or a password |

## Exercises

| Command | Expected result |
| --- | --- |
| `docker logs --tail 1 osa-sp-057-orders-1` | 25 records, read without a stored password |
| `docker exec osa-sp-057-orders-1 python /service.py call GET /records` | The records, because the orders service is on the list |
| `docker exec osa-sp-057-orders-1 python /service.py call DELETE /records` | A refusal: the orders service may read and nothing else |
| `./lab as kit python /service.py call GET /records` | No identity, because nobody registered Kit's container |
| `./lab as ravi bao read database/creds/records` | A refusal, although Ravi's team owns the service |
| `./lab as omar bao lease revoke -prefix database/creds/records` | The job goes on reading its records with a new account |
| `./lab network` | Each open connection with a count, and the number of packets refused |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Applications | `identity.osa.test` | 8081 | The agent on the applications' machine proves the machine, and collects identities for its services |
| Applications | `records.osa.test` | 8443 | The orders service reads the customer records |
| `records.osa.test` | `keys.osa.test` | 8200 | The records service fetches its database password |
| `keys.osa.test` | `db.osa.test` | 5432 | The key service makes and removes database accounts |
| Administration | `keys.osa.test` | 8200 | The platform engineer, the custodians and security operations sign in to the key service |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.40.10` | `keys.osa.test` | OpenBao: key-value, transit, database and SSH engines, with sign-in by client certificate |
| `10.77.40.20` | `identity.osa.test` | SPIRE server and agent: X.509 identities for workloads |
| `10.77.30.10` | `db.osa.test` | PostgreSQL: the records |
| `10.77.30.20` | `records.osa.test` | The records service, over mutual TLS |
| `10.77.20.20` | `orders.osa.test` | The orders service, over mutual TLS |

## Scenario: certificate-not-renewed

The orders service drops out of the issuer's register, so it gets no new certificate. The one that it holds goes on working for a few minutes. The records service sees that its caller's certificate is running out, and Omar gets the alert before it ends. The orders service goes back in the register, and has a new certificate in time.

It plays a threat of the pattern: A certificate expires and a service stops. The event is a fault.

`./lab play certificate-not-renewed` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play certificate-not-renewed event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play certificate-not-renewed --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 1 of 1 proofs held (alert 202 s, contained 203 s, normal work 212 s) | 0 of 1 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/certificate-not-renewed/event.json) and [`defence.json`](scenarios/certificate-not-renewed/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The orders service leaves the issuer's register | The lab itself | A clean-up took one entry too many. The service itself notices nothing yet | Register each workload | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | Whoever is called sees how long the caller's certificate lasts. The alert comes with 100 seconds left. In production, allow days | Report unusual use | Time to the alert |
| See whose service it is | `omar` | The register names one owner for each workload, and the alert carries that name | Register each workload |  |
| Ask the issuer about its register | The lab itself | The orders service is missing there, and the others aren't. So the issuer works |  | Does this playbook fit? |
| Put the service back in the register | The lab itself | The platform team's work, which the lab does for them. The entry has an owner, a purpose and a review date | Register each workload | Time to containment |
| Wait for a call with a new certificate | `omar` | The service asks again every ten seconds, so nobody restarts it | Issue a short-lived credential, Verify the caller | Time to normal work |
| Look back once the old certificate has ended | The lab itself | Every call was answered, before that moment and after it | Call the service | Proof |

Possible outcomes of the response:

- No alert came. Look at the records of the service that is called, and at the limit for the alert
- Call the service owner. A step failed, so people decide what comes next
- Ask for help: this playbook doesn't fit. The service is in the register, or others are missing as well. Then the issuer itself has the fault. Ask the platform team, and leave the register alone
- The service never stopped. Find out who took the entry away, and why nobody had to agree

## Test coverage

The last run was on 2027-01-01: 30 of 30 checks passed. Of the pattern's 13 steps, 7 are tested in full and 6 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Create the root key | in part | A hardware security module, and a witness or a video |
| Protect the signing keys | in part | A FIPS 140-3 module, and a change of key on its schedule |
| Register each workload | in full |  |
| Give only the access needed | in part | A second person's approval of each new rule, which SP-071 adds |
| Prove where the workload runs | in full |  |
| Issue a short-lived credential | in full |  |
| Fetch a stored secret | in full |  |
| Call the service | in part | A key that can't leave its machine, such as one in a TPM |
| Verify the caller | in full |  |
| Change stored secrets | in full |  |
| Report unusual use | in part | The alert itself, and a person on the case that day |
| Search for leaked secrets | in part | Images and logs, and the alert to the owner |
| Disable the compromised identity | in full |  |

## Notes

- Whoever writes the rules can reach what the rules protect. Mei can't touch the root key or the signing keys, but can write a rule that lets Mei read a database password. Both commands are in the key service's log. `./lab up SP-071` closes the gap: Mei then asks for a new rule, and the system's owner approves it.
- A thief who copies both the certificate and the key from a service can use them from the applications zone until they run out, which takes at most five minutes. A key that can't leave its machine would stop that too.
- The identity service recognises a container by its label and its image, so whoever may start containers can start one that passes for a service. Its agent reads Docker's socket, which is as good as root on the VM.
- The key service comes back closed after a restart. Services go on with the password they hold, which lasts at most five minutes. Two custodians open it: `./lab as nia`, then `bao operator unseal $(cat /part)`, and the same as Sol.
