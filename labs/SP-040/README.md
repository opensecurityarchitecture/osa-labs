<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-040 Post-Quantum Cryptography and Quantum Readiness

Two public services, an old controller behind an encryption gateway, backups and signed releases, first with the cryptography that many organisations have today. One command then moves all of it to hybrid key exchange, an ML-DSA certificate chain, ML-KEM for the backups' keys and two signatures on each release.

It builds [SP-040 Post-Quantum Cryptography and Quantum Readiness](https://www.opensecurityarchitecture.org/patterns/sp-040/) with OpenSSL and nginx.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 2 GB of memory and 3 GB of free disk. The first run downloads about 110 MB, and 200 MB more for Kit's workstation. In our last run the VM used 0.9 GB at rest and at most 1.0 GB during the checks. Beside labs that are already up, this one adds 0.0 GB.

```
./lab install SP-040
./lab up SP-040
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Mei Decker | Platform Engineer | `./lab as mei` | Apply a cryptography policy, scan every system, and write the inventory |
| Ana Cody | Developer | `./lab as ana` | Write backups, and sign and install releases |
| Nia Locke | Key Custodian | `./lab as nia` | Replace certificate authorities, certificates and the keys that wrap the backups' keys |
| Omar Vigil | Security Operations | `./lab as omar` | Read which key exchange each session used, and what a broken algorithm would expose |
| Noor Finch | Security Architect | `./lab as noor` | Decide from the inventory what migrates next |
| Kit Probert | Penetration Tester | `./lab as kit` | Connect from outside with any algorithm, through OpenSSL |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The public site | `https://www.osa.test` | Prefers hybrid key exchange after the move, and still answers a classical client |
| Payments | `https://payments.osa.test` | Refuses a classical client after the move |
| The two policies | `labs/SP-040/policy` | The one place that names algorithms. Every server's settings are written from it |
| The inventory (CBOM) | `~/.osa-labs/evidence/sp-040/inventory/cbom.json` | Each algorithm in use, with its system and owner, in CycloneDX's format |
| Session log | `~/.osa-labs/evidence/sp-040/logs` | The key exchange that each client and server agreed |
| Alerts | `~/.osa-labs/evidence/sp-040/inventory/alerts.jsonl` | Refused classical clients, strangers at the old system and refused releases |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as mei crypto scan` | Each system with its algorithms. The inventory is written from this |
| `./lab as mei crypto apply after` | New settings and certificates for every server, without a restart |
| `./lab kali curl -sk --curves X25519MLKEM768 https://payments.osa.test` | A hybrid session |
| `./lab kali curl -skv --curves X25519 https://payments.osa.test` | A refusal, and an alert for Omar |
| `./lab as nia crypto rewrap` | New wrapping for each key. The data stays as it is |
| `./lab as noor crypto rank` | The systems that still have something to move, with an owner and a date |
| `./lab as omar crypto exposed P-256` | Each place that depends on it, in seconds |
| `./lab as mei crypto apply before` | The lab as it was, to try again |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause |
| [OpenSSL](https://github.com/openssl/openssl) | Post-quantum key exchange and signatures | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Outside | `www.osa.test` | 443 | Customers read the public pages |
| Outside | `payments.osa.test` | 443 | Partners send payments, with post-quantum key exchange only |
| Administration | `www.osa.test` | 443 | The inventory's scan |
| Administration | `payments.osa.test` | 443 | The inventory's scan |
| Administration | `gateway.osa.test` | 443 | The engineers' only way to the old controller, and the inventory's scan |
| `gateway.osa.test` | `controller.osa.test` | 443 | The encryption gateway passes calls on. No other application may |
| Security | Nothing |  | Security operations read the logs. They connect to nothing |
| Old systems | Nothing |  | The old controller. It connects to nothing |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.10.30` | `www.osa.test` | The public site (nginx) |
| `10.77.10.31` | `payments.osa.test` | An interface for partners, with post-quantum key exchange only (nginx) |
| `10.77.20.40` | `gateway.osa.test` | TLS in front of the old controller (nginx) |
| `10.77.110.10` | `controller.osa.test` | An old controller that speaks RSA only |

## Scenario: signature-missing

An old build machine makes release 9.1 and signs it with the older algorithm alone. Ana doesn't know that, and installs it. The installer refuses the release and tells Omar which signature is missing. The old release still runs. Ana signs again with both algorithms, and the installer takes it.

It plays these threats of the pattern: Signature forgery and non-repudiation loss. Supply chain cryptographic dependency. The event is a mistake.

`./lab play signature-missing` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play signature-missing event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play signature-missing --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 2 of 2 proofs held (alert 2 s, contained 3 s, normal work 5 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/signature-missing/event.json) and [`defence.json`](scenarios/signature-missing/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The old build machine makes the release | The lab itself | It never heard of the new policy |  |  |
| Install release 9.1 | `ana` | Ana expects it to work, and the installer refuses it | Install only verified software | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It comes from the installer, and has the release and the reason | Install only verified software | Time to the alert |
| Look at the release's signatures | `ana` | The older one is there. A missing signature can be a mistake or a forgery, so nobody installs it by another way | Add a post-quantum signature | Does this playbook fit? |
| See which release runs | `ana` | The refused one changed nothing | Install only verified software | Time to containment |
| Sign the release again | `ana` | On the machine that has both keys, from the program itself | Add a post-quantum signature |  |
| Install release 9.1 again | `ana` | The installer checks both signatures | Install only verified software | Time to normal work |
| See which release runs now | `ana` | The new one | Install only verified software | Proof |
| Try the older release | `ana` | The installer doesn't go back, so an old flaw can't return | Install only verified software | Proof |

Possible outcomes of the response:

- No alert came. Look at the installer's output on Ana's desk
- Ask for help: this playbook doesn't fit. The older signature is missing too, or the new one is there. That isn't an old build machine. Treat the release as a forgery until somebody has shown where it came from, and ask Noor
- Call the owner of the release process. A step failed, so people decide what comes next
- The release has both signatures. Find every build machine that still signs with one, and give it the new policy

## Test coverage

The last run was on 2027-01-01: 34 of 34 checks passed. Of the pattern's 16 steps, 8 are tested in full and 6 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Find where cryptography is used | in part | Source code and SSH, which a scan of the network doesn't show |
| Set the approved algorithms | in full |  |
| Agree a hybrid session key | in part | A browser. The clients here are OpenSSL and curl |
| Replace P-256 public chains | in part | A public certificate authority. The lab has one of its own |
| Decide what to move next | in full |  |
| Ask suppliers for dates | not tested | A conversation with each supplier |
| Single route to old systems | in full |  |
| Isolate systems that can't move | in full |  |
| Upgrade the key hardware | not tested | Key hardware. The lab's keys are files |
| Re-encrypt the data keys | in full |  |
| Add post-quantum certificates | in full |  |
| Add a post-quantum signature | in part | Signing keys inside key hardware |
| Install only verified software | in full |  |
| Report classical sessions | in full |  |
| Check a reported break | in part | An exercise with people: somebody brings a false claim, and the team decides that day |
| Replace the exposed keys | in part | Clients that refuse a revoked certificate |

## Notes

- A list with the hybrid group first isn't enough. OpenSSL 3.5 picks among the groups that the client already sent a key for, so a client that knows both and sent a key for X25519 stays on X25519. The slash in `X25519MLKEM768/X25519`, in `crypto.py`, puts the hybrid group in a tier of its own, and the server then asks the client for it. The lab's first test run found this.
- The keys of the certificate authorities, the signing keys and the key that wraps the backups' keys are files on the VM. In production they stay in key hardware that lists ML-KEM and ML-DSA on its certificate.
- The command `crypto` wraps a backup's key in a short form made for this lab: ML-KEM agrees a secret, and the secret masks the key. A product uses a published format for this, with a check that nobody changed the wrapped key.
- A client has to know the lab's two roots. They are in `~/.osa-labs/sp-040/served/trust.pem`. The examples with curl use `-k`, because Kit's workstation is a stranger to the lab.
- The drill replaces certificates and leaves out revocation. A client that still holds an old certificate accepts it until it runs out, after 30 days.
