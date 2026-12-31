<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-037 Privileged User Management

One way in for administrators. A request names a system, a ticket and the hours, and the system's owner approves it. The key service then signs a certificate for that task alone, and a broker opens the session, records it and closes it on time.

It builds [SP-037 Privileged User Management](https://www.opensecurityarchitecture.org/patterns/sp-037/) with OpenSSH, OpenBao and SPIRE.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 6 GB of free disk. The first run downloads about 350 MB. In our last run the VM used 1.1 GB at rest and at most 1.2 GB during the checks. Beside labs that are already up, this one adds 0.1 GB.

```
./lab install SP-037
./lab up SP-037
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-037` starts SP-057 first. `./lab test` runs the checks of both labs, and `./lab test SP-037` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `access`, `broker`, `recordings` | OpenBao signs an SSH certificate for each session, in a namespace of its own with one signing key per tier. SPIRE issues the identities of the request service, the broker and the recording store |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Mei Decker | Platform Engineer | `./lab as mei` | Request access to one system at a time, and open the session that was granted. Mei holds no password and no permanent key |
| Ana Cody | Developer | `./lab as ana` | Approve requests for `server-1`, and open a case for a supplier there |
| Ravi Fyles | Developer | `./lab as ravi` | Approve requests for `laptop-1`, and open a case for a supplier there |
| Noor Finch | Security Architect | `./lab as noor` | Approve requests for the directory, together with Omar, and unlock an account |
| Omar Vigil | Security Operations | `./lab as omar` | Close every session of an account and lock it, and play a recording by its case number |
| Tom Tinker | Supplier Engineer | `./lab as tom` | Work on one system for one case, once an employee has opened it |
| Nia Locke | Key Custodian | `./lab as nia` | Take an emergency account from the first safe, and reach the systems while the broker is down |
| Sol Keyes | Key Custodian | `./lab as sol` | Take an emergency account from the second safe, and reach the systems while the broker is down |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `https://access.osa.test:8443` | The command `access` asks for a system, approves a request, opens a session and closes it |
| The broker | `broker.osa.test`, port 22 | The one address that administers all three systems. It gives nobody a shell of its own |
| Access requests | `~/.osa-labs/evidence/sp-037/access/requests.jsonl` | Who asked for which system, with which ticket, who approved it, and every refusal with its reason |
| Session recordings | `~/.osa-labs/evidence/sp-037/recordings/recordings/` | Each session in asciinema's format, with a file of checksums beside it |
| Alerts to the duty analyst | `~/.osa-labs/evidence/sp-037/recordings/alerts.jsonl` | Emergency access, a way around the broker, a certificate used in the wrong place, and too many requests |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as mei access ask server-1 4700` | A refusal. Ticket 4700 was closed last month |
| `./lab as mei access ask server-1 4711` | A number, and the owner who can approve it |
| `./lab as mei access approve last` | A refusal |
| `./lab as ana access approve last` | Access for one hour, to this one system |
| `./lab as mei access ssh server-1 "echo renewed > /srv/settings/certificate; cat /srv/settings/certificate"` | The change is made. Leave the command out and you have a shell |
| `./lab as mei ssh -o ConnectTimeout=3 admin@server-1.osa.test` | No answer. The firewall lets only the broker through |
| `./lab as omar access recordings` | A name with the request, the system and the person |
| `./lab as tom access visit hostname` | A refusal. Tom's key is on the list, and it opens nothing |
| `./lab as ana access invite tom server-1 4712 && ./lab as tom access visit id` | Tom works on the shop's server for an hour, and is recorded like everybody else |
| `./lab as nia access emergency directory hostname; sleep 3; tail -1 ${LAB_HOME:-~/.osa-labs}/evidence/sp-037/recordings/alerts.jsonl` | Access without the broker, and an alert within seconds |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [OpenSSH](https://github.com/openssh/openssh-portable) | Remote administration, with certificates | BSD, and freer |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Administration | `access.osa.test` | 8443 | Administrators ask for access from their workstations, and the broker looks up what was granted |
| Users | `access.osa.test` | 8443 | Owners approve requests for their systems, and open a case for a supplier |
| Security | `access.osa.test` | 8443 | Security operations close sessions and lock accounts |
| `broker.osa.test` | `directory.osa.test` | 22 | The one way to administer tier 0 |
| `broker.osa.test` | `server-1.osa.test` | 22 | The one way to administer tier 1 |
| `broker.osa.test` | `laptop-1.osa.test` | 22 | The one way to administer tier 2 |
| `broker.osa.test` | `recordings.osa.test` | 8443 | Each session goes to the recording store while it happens |
| Outside | `broker.osa.test` | 22 | A supplier's engineer reaches the broker, and nothing behind it |
| `emergency.osa.test` | `directory.osa.test` | 22 | Emergency access when the broker is down |
| `emergency.osa.test` | `server-1.osa.test` | 22 | Emergency access when the broker is down |
| `emergency.osa.test` | `laptop-1.osa.test` | 22 | Emergency access when the broker is down |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.40.50` | `directory.osa.test` | A tier 0 system, reached over SSH |
| `10.77.40.60` | `access.osa.test` | The service that takes requests for access |
| `10.77.50.40` | `broker.osa.test` | OpenSSH: the jump host that records each session |
| `10.77.50.60` | `emergency.osa.test` | The workstation beside the safe, for emergency accounts |
| `10.77.20.50` | `server-1.osa.test` | A tier 1 system, reached over SSH |
| `10.77.70.50` | `laptop-1.osa.test` | A tier 2 system, reached over SSH |
| `10.77.60.40` | `recordings.osa.test` | The store for session recordings |

## Scenario: admin-by-hand

Mei has approved access to a server for one task. In that session Mei adds an administrator's account for a colleague, to save time. The daily scan takes the new account off the administrators' list and tells Omar. Omar closes every session that Mei has, and reads in the recording what happened. Once that's clear, Mei removes the account under a new approval.

It plays these threats of the pattern: A group or role gives more rights than intended. An administrator misuses approved access. The event is a misuse.

`./lab play admin-by-hand` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play admin-by-hand event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play admin-by-hand --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 18 s, contained 20 s, normal work 27 s) | 1 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/admin-by-hand/event.json) and [`defence.json`](scenarios/admin-by-hand/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Ask for access to the server | `mei` | With an open ticket, for one hour | Request access for one task |  |
| Approve the access | `ana` | Ana answers for the server, and the ticket is about its certificate | Approve the request |  |
| Add an administrator by hand | `mei` | This isn't in the ticket | Make the approved change | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | The scan runs every 20 seconds here, and it has removed the right already | Review access every quarter | Time to the alert |
| See who had a session on the server | `omar` | The alert names the new account and not who made it. Mei had an approved session at that time |  | Does this playbook fit? |
| Close every session of the account | `omar` | Mei's account is locked until another person opens it | End a suspicious session | Time to containment |
| Read what happened in the session | `omar` | The recording opens with the number of a case, and that is written down | Investigate unusual sessions, Store the recording separately |  |
| Open the account again | `noor` | Mei has explained it to Omar. Omar can't open the account alone | End a suspicious session |  |
| Ask for access to clean up | `mei` | A request of its own, so the approval is for this | Request access for one task |  |
| Approve the clean-up | `ana` | Ana knows this time what will be done | Approve the request |  |
| Remove the account | `mei` | The scan took its rights, and the account itself was still there | Make the approved change | Time to normal work |
| Look for the account | `mei` | It's gone from the server | Review access every quarter | Proof |
| Read the list of administrators | `mei` | The two accounts that were approved, and no other | Review access every quarter | Proof |

Possible outcomes of the response:

- No alert came. Look at the daily scan, and at the list of approved administrators
- Ask for help: this playbook doesn't fit. Mei had no session there, so the account came from somewhere else. That is a worse day than this playbook was written for. Ask Grace to lead it as an incident
- Call the service owner. A step failed, so people decide what comes next
- The server has the administrators that were approved. Give the colleague a way to ask for access, so that the next one needs no shortcut

## Test coverage

The last run was on 2026-12-30: 52 of 52 checks passed. Of the pattern's 16 steps, 4 are tested in full and 12 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Protect the access platform | in part | A hardware module for the master key, and a FIDO2 key for each administrator |
| Separate administration by tier | in part | A cloud console |
| Use a separate workstation | in part | A computer of its own, with its device key in a TPM |
| Request access for one task | in part | A fresh sign-in with a FIDO2 key. Certificates stand in here |
| Approve the request | in full |  |
| Grant access for set hours | in full |  |
| Single access route | in part | Sessions over RDP |
| Admit a supplier for one case | in part | An employee who watches the session |
| Keep the password off the device | in part | Systems that only take a password, which the broker enters and then changes |
| Make the approved change | in full |  |
| Store the recording separately | in part | Storage that refuses any change for a year |
| Investigate unusual sessions | in part | The call itself, to a person at night |
| End a suspicious session | in full |  |
| Review access every quarter | in part | The quarterly review itself, in which owners confirm each right |
| Open emergency access | in part | Two safes, two hardware keys, and a drill without the office network |
| Restore the access platform | in part | Clean servers, and the key service's own backup, which SP-056's lab will cover |

## Notes

- The directory is tier 0, so it takes both of its owners: `./lab as mei access ask directory 4714`, then `./lab as noor access approve last` and `./lab as omar access approve last`.
- Twenty requests in ten minutes lock the account. Noor opens it again: `./lab as noor access unlock mei`.
- Tickets, owners and time limits are in `plane/policy.json`. Change them there, and run `./lab up SP-037` again.
