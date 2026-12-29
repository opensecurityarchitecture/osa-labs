<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-040 Post-Quantum Cryptography and Quantum Readiness

Two public services, an old controller behind an encryption gateway, backups and signed releases, first with the cryptography that many organisations have today. One command then moves all of it to hybrid key exchange, an ML-DSA certificate chain, ML-KEM for the backups' keys and two signatures on each release.

It builds [SP-040 Post-Quantum Cryptography and Quantum Readiness](https://www.opensecurityarchitecture.org/patterns/sp-040/) with OpenSSL and nginx.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 2 GB of memory and 3 GB of free disk. The first run downloads about 110 MB, and 200 MB more for Kit's workstation.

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
| Mei | Platform Engineer | `./lab as mei` | Apply a cryptography policy, scan every system, and write the inventory |
| Ana | Developer | `./lab as ana` | Write backups, and sign and install releases |
| Nia | Key Custodian | `./lab as nia` | Replace certificate authorities, certificates and the keys that wrap the backups' keys |
| Omar | Security Operations | `./lab as omar` | Read which key exchange each session used, and what a broken algorithm would expose |
| Noor | Security Architect | `./lab as noor` | Decide from the inventory what migrates next |
| Kit | Penetration Tester | `./lab as kit` | Connect from outside with any algorithm, through OpenSSL |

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

## Network connections

The lab uses the zones of [the lab network](../../README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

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

## Test coverage

The last run was on 2026-12-29: 34 of 34 checks passed.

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
