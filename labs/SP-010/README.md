<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-010 Identity Management

One place where identities begin and end. The HR record makes an account, gives it the roles of the job and closes it everywhere on the last day. People sign in once, with a passkey, and each application checks the answer and decides for itself.

It builds [SP-010 Identity Management](https://www.opensecurityarchitecture.org/patterns/sp-010/) with Keycloak, PostgreSQL, nginx and SPIRE.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 7 GB of free disk. The first run downloads about 650 MB. In our last run the VM used 1.7 GB at rest and at most 1.9 GB during the checks. Beside labs that are already up, this one adds 0.9 GB.

```
./lab install SP-010
./lab up SP-010
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-010` starts SP-057 first. `./lab test` runs the checks of both labs, and `./lab test SP-010` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | image `osa-service:lab`, SPIFFE identities for `people`, `hr`, `leave`, `expenses` | SPIRE issues the identities of the people service and the applications, which sign in to each other with them. The lab's certificate authority signs the certificates of the sign-in service |

## Required by

These labs require this one, and `./lab up` starts it for them:

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-030 API Security](../SP-030/) | `login.osa.test:8443`, `people.osa.test:8443` | The customers with their passkeys, and the service desk |
| [SP-032 Modern Authentication](../SP-032/) | `login.osa.test:8444`, `partner.osa.test:8443`, `people.osa.test:8443`, image `osa-people:lab` | The sign-in service with its people, passkeys, partner and watch. SP-032 adds applications, a check of the device and emergency accounts to the same realm |
| [SP-056 Backup and Recovery Vault](../SP-056/) | `login.osa.test:8443`, `login.osa.test:8444` | The company whose sign-in service, leave system and expenses system are backed up, and rebuilt in the clean room |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Hana Hyer | Human Resources | `./lab as hana` | Register a new employee, change a job, and end a contract |
| Paul Reeve | Manager | `./lab as paul` | Approve access to the roles in the applications, confirm the identity of somebody who lost their keys, and review access rights |
| Noor Finch | Security Architect | `./lab as noor` | Approve access to security roles, and read the register of every identity |
| Dora Bell | Service Desk | `./lab as dora` | Start the replacement of a lost sign-in method. The manager confirms it |
| Ana Cody | Developer | `./lab as ana` | Request leave, and request more access |
| Ravi Fyles | Developer | `./lab as ravi` | Request leave, and request more access |
| Zoe Newcombe | New Starter | `./lab as zoe` | Request leave and more access, once Hana has registered Zoe |
| Idris Badger | Identity Administrator | `./lab as idris` | Change the sign-in service, from the administrators' zone and with both keys. The private halves of the signing keys stay hidden here too |
| Omar Vigil | Security Operations | `./lab as omar` | Read the identity alerts, and take the case |
| Vera Summers | Accountant | `./lab as vera` | Sign in at the partner, a firm of accountants, and read the expense claims with that account |
| Kit Probert | Penetration Tester | `./lab as kit` | Run a phishing copy of the sign-in page, at a look-alike address |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `office`, on every desk | The command `office` is a browser with that person's passkeys in it. It signs in, opens the applications and does something there |
| Sign-in | `https://login.osa.test:8443` | Keycloak, behind a door in the DMZ that lets only the sign-in pages through. Every application sends people here. Its administration is on port 8444, for the administrators' zone alone |
| Access register | `~/.osa-labs/evidence/sp-010/people.jsonl` | Each account created and closed, and each role granted and removed, with the reason |
| Sign-ins and changes | `~/.osa-labs/evidence/sp-010/sign-ins.jsonl` | What the sign-in service recorded, with the person and the address |
| Alerts | `~/.osa-labs/evidence/sp-010/alerts.jsonl` | A new partner, a new signing key, a change to how people sign in, and a watch that sees nothing |

## Exercises

| Command | Expected result |
| --- | --- |
| `for p in hana paul dora idris; do ./lab as $p office enrol; done` | A passkey on each device and a spare key, made with the code that came to each phone |
| `./lab as hana office hire zoe Developer paul` | A new HR record. The account follows by itself |
| `sleep 2; ./lab as zoe office enrol && ./lab as zoe office open leave` | Zoe is in the leave system. Look at `"roles"`: only `staff` |
| `./lab as zoe office ask expenses-raise "I travel to the customers" 30 && ./lab as paul office approve last` | A role for 30 days, with the reason and the approver on record |
| `./lab as zoe office ask expenses-pay "I could pay them as well"` | A refusal: whoever claims a payment may not make it |
| `AWAY=1 WITH=device ./lab as zoe office open expenses` | A refusal. From outside it takes the second key as well |
| `(./lab as kit timeout 25 relay > /dev/null 2>&1 &); sleep 6; ./lab as zoe office visit https://login.labs.test:8443/` | The page is a perfect copy, and the passkey belongs to another address |
| `./lab as dora office reset zoe && ./lab as paul office confirm zoe` | A code on Zoe's registered phone, after the manager's yes |
| `./lab as idris office trust firm https://firm.example; sleep 9; ./lab as omar office alerts \| grep -v GROUP \| tail -1; ./lab as idris office distrust firm > /dev/null` | An alert within seconds, with the name of whoever did it |
| `./lab as zoe office enrol && ./lab as zoe office open leave > /dev/null && ./lab as hana office end zoe > /dev/null && ./lab as zoe office open leave` | The session has ended, the account is closed, and the sign-in service no longer knows Zoe's passkey |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Keycloak](https://github.com/keycloak/keycloak) | Sign-in service: OpenID Connect, passkeys and account provisioning | Apache-2.0 |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Users | `login.osa.test` | 8443 | People sign in |
| Outside | `login.osa.test` | 8443 | People sign in from outside, and the partner's people come back from their own sign-in service |
| Administration | `login.osa.test` | 8443 | Identity administrators sign in like everybody else |
| Applications | `login.osa.test` | 8443 | Applications exchange a code for the user's identity, and read the public keys |
| `people.osa.test` | `login.osa.test` | 8443 | The people service signs people in as well |
| Administration | `login.osa.test` | 8444 | Identity administrators change the sign-in service, from their own zone alone |
| `people.osa.test` | `login.osa.test` | 8444 | The people service makes accounts, gives roles and closes accounts |
| `identity-watch.osa.test` | `login.osa.test` | 8444 | The watch reads each sign-in and each change |
| `identity-watch.osa.test` | `login.osa.test` | 8443 | The watch signs in with its own key |
| `login.osa.test` | `sign-in-server.osa.test` | 8443 | The door passes on what it lets in |
| `sign-in-server.osa.test` | `leave.osa.test` | 8443 | The sign-in service says that a session has ended |
| `sign-in-server.osa.test` | `expenses.osa.test` | 8443 | The same |
| `sign-in-server.osa.test` | `hr.osa.test` | 8443 | The same |
| `sign-in-server.osa.test` | `partner.osa.test` | 8443 | The sign-in service exchanges the partner's code for the identity of its employee |
| `hr.osa.test` | `people.osa.test` | 8443 | Each change in the HR records |
| `people.osa.test` | `leave.osa.test` | 8443 | Accounts opened and closed, by SCIM |
| `people.osa.test` | `expenses.osa.test` | 8443 | The same |
| `people.osa.test` | `hr.osa.test` | 8443 | The people service ends the sessions of somebody whose access changed |
| Users | `leave.osa.test` | 8443 | People ask for leave |
| Users | `expenses.osa.test` | 8443 | People claim expenses |
| Users | `hr.osa.test` | 8443 | Human resources keep the records |
| Users | `people.osa.test` | 8443 | People ask for access, and owners approve and review it |
| Administration | `people.osa.test` | 8443 | Identity administrators make their own keys, and read the register |
| Users | `login.labs.test` | 8443 | A link in a message takes people to Kit's copy of the sign-in page |
| Outside | `expenses.osa.test` | 8443 | Staff on the road and the accountants. The application checks every request itself |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `203.0.113.40` | `partner.osa.test` | The firm of accountants, a partner with a sign-in service of its own |
| `203.0.113.50` | `login.labs.test` | Kit's copy of the sign-in page, on an address that looks like ours |
| `10.77.10.40` | `login.osa.test` | Keycloak behind nginx: the pages where people sign in, and on port 8444 its administration |
| `10.77.40.81` | `sign-in-server.osa.test` | Keycloak itself, which only the door in front of it calls |
| `10.77.40.90` | `people.osa.test` | The people service: accounts, roles, approvals and reviews |
| `10.77.20.70` | `hr.osa.test` | The HR system, the source of every employee account |
| `10.77.20.80` | `leave.osa.test` | The leave system |
| `10.77.20.90` | `expenses.osa.test` | The expense claims |
| `10.77.60.50` | `identity-watch.osa.test` | The program that reads the sign-in records and raises alerts |

## Scenario: leaver

The expenses system drops off the network. Soon after, Zoe's contract ends, so one application can't hear of it. Omar hears that an account is still open. Idris confirms that Zoe can't sign in anywhere. The expenses system comes back, and Noor waits until it has confirmed.

It plays a threat of the pattern: A leaver's account still works. The event is a fault.

`./lab play leaver` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play leaver event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play leaver --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 3 of 3 proofs held (alert 19 s, contained 20 s, normal work 25 s) | 2 of 3 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/leaver/event.json) and [`defence.json`](scenarios/leaver/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The expenses system drops off the network | The lab itself | Nobody reaches it, and the people service doesn't either |  |  |
| End Zoe's contract | `hana` | Zoe has an account and an open session in the expenses system | Close the account everywhere | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | An account that should be closed is still open after ten seconds. In production, allow an hour | Report sign-ins and changes, Close the account everywhere | Time to the alert |
| See which application hasn't confirmed | `noor` | The register names the applications that the change still waits for | Close the account everywhere | Does this playbook fit? |
| Check that sign-in is closed | `idris` | Every application sends people to the one sign-in service, so this ends each new sign-in at once | Close the account everywhere, Single sign-on | Time to containment |
| Bring the expenses system back | The lab itself | The platform team's work, which the lab does for them |  |  |
| Wait until every application has confirmed | `noor` | The people service goes on asking by itself, and then writes down when the account closed | Close the account everywhere | Time to normal work |
| Open the expenses system as Zoe | `zoe` | The session from before has ended, and a new sign-in is refused. The answer has to come from a system that is running | Close the account everywhere | Proof |
| Read who may do what in the expenses system | `paul` | Zoe isn't among them | Review access rights | Proof |
| Open the leave system as Ana | `ana` | The others work as before | Single sign-on | Proof |

Possible outcomes of the response:

- No alert came. Read the people service's log for Zoe, and mend the alert
- Ask for help: this playbook doesn't fit. The register waits for another application, or for none at all. Ask Idris, who runs the sign-in service, before you mend anything
- Call the owner of the expenses system. A step failed, so people decide what comes next
- Zoe's access has ended everywhere. Ask the owner of the expenses system what Zoe did there between the end of the contract and the closing

## Scenario: partner-nobody-asked-for

Idris adds a second firm to the sign-in service, as a favour. No request names it, and its people could sign in here from now on. Omar gets an alert with the name of whoever made the change. Idris looks whether anybody came in through the new partner, and removes it. The partner that was agreed still works.

It plays these threats of the pattern: An attacker adds a sign-in service of their own. An administrator grants themselves access. The event is a misuse.

`./lab play partner-nobody-asked-for` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play partner-nobody-asked-for event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play partner-nobody-asked-for --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 6 s, contained 8 s, normal work 11 s) | 1 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/partner-nobody-asked-for/event.json) and [`defence.json`](scenarios/partner-nobody-asked-for/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Accept a partner without a request | `idris` | The firm's name and address are made up | Accept a partner's sign-in | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | Every change that could let somebody in raises one | Report sign-ins and changes | Time to the alert |
| See who came in through it | `idris` | Before it's removed, since the list goes with it. Nobody did | Accept a partner's sign-in, Report sign-ins and changes | Does this playbook fit? |
| Remove the partner | `idris` | Omar has called, and there is no request | Accept a partner's sign-in | Time to containment |
| Find the removal in the records | `omar` | It names who did it as well | Report sign-ins and changes | Time to normal work |
| Read the list of partners | `idris` | The new one isn't among them | Accept a partner's sign-in | Proof |
| Sign in through the agreed partner | `vera` | Vera works for the accountants, and nothing has changed for them | Accept a partner's sign-in, Single sign-on | Proof |

Possible outcomes of the response:

- No alert came. Look at the watch over the sign-in service's records
- Ask for help: this playbook doesn't fit. Somebody has signed in through it already. Removing it now would remove the list of who did. Ask Grace to lead this as an incident
- Call the service owner. A step failed, so people decide what comes next
- People sign in through the partner that was agreed, and no other. Let a second person approve each new partner

## Test coverage

The last run was on 2026-12-31: 67 of 67 checks passed. Of the pattern's 16 steps, 9 are tested in full and 6 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Protect the identity platform | in part | A hardware module for the signing keys, and a second person for each change |
| Set a source per identity type | in full |  |
| Create accounts from HR records | in full |  |
| Verify the person's identity | not tested | Identity proofing with a liveness check, which needs a camera and a person |
| Issue a sign-in method | in part | The same with a browser and a hardware key. A program that keeps the browser's rules stands in here |
| Approve extra access | in full |  |
| Single sign-on | in part | Risk from the device itself, such as a missing update |
| Accept a partner's sign-in | in full |  |
| Confirm the user's identity | in full |  |
| Authorise each request | in full |  |
| Update access on a job change | in full |  |
| Close the account everywhere | in full |  |
| Replace a lost sign-in method | in part | The telephone call itself. A file stands in for the phone |
| Review access rights | in full |  |
| Report sign-ins and changes | in part | The SIEM, which SP-031's lab will bring |
| Restore the directory | in part | Kerberos and its krbtgt key, which a directory from Microsoft has. A copy on a medium of its own |

## Notes

- Roles, owners, conflicts and what each job brings are in `company.json`. Change them there, and run `./lab up SP-010` again.
- The setup of the sign-in service has a key of its own, in `~/.osa-labs/sign-in/setup`. In production, keep that key with two custodians, as in SP-057.
- A code for somebody new lasts a week, and one after a reset lasts 15 minutes. If nobody made their keys in the first week, build the lab again.
- Every program here signs in with a certificate or a signed statement. The only password in the lab is the code on the phone, and it goes as soon as the passkeys are there.
- Two things end a session here. The sign-in service tells each application, and so does the people service. The second is needed: when a sign-in code is used twice, Keycloak takes that application out of the person's session, and then doesn't tell it of a sign-out.
