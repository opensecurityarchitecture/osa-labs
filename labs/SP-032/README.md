<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-032 Modern Authentication

One way to sign in for a new application, an API and an old one. People use a passkey on a computer that the company manages, tokens stay on the server and are bound to a key, and two people decide about every change to the sign-in service.

It builds [SP-032 Modern Authentication](https://www.opensecurityarchitecture.org/patterns/sp-032/) with Keycloak, Gitea, nginx and SPIRE.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 6 GB of memory and 9 GB of free disk. The first run downloads about 900 MB. In our last run the VM used 2.2 GB at rest and at most 2.6 GB during the checks. Beside labs that are already up, this one adds 0.1 GB.

```
./lab install SP-032
./lab up SP-032
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-032` starts SP-010, SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-032` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-010 Identity Management](../SP-010/) | `login.osa.test:8444`, `partner.osa.test:8443`, `people.osa.test:8443`, image `osa-people:lab` | The sign-in service with its people, passkeys, partner and watch. SP-032 adds applications, a check of the device and emergency accounts to the same realm |
| [SP-057 Workload Identity and Secrets](../SP-057/) | SPIFFE identities for `portal`, `records-api`, `legacy-gateway`, `payroll-old`, `signin-config` | SPIRE issues the identities of the portal, the API, the gateway and the old payroll. The lab's certificate authority signs people's certificates |
| [SP-058 Software Supply Chain](../SP-058/) | `code.osa.test:8443` | The code server holds the approved settings of the sign-in service, and a second person approves each change there |

## Required by

These labs require this one, and `./lab up` starts it for them:

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-029 Zero Trust Architecture](../SP-029/) | `signin-config.osa.test:8443`, image `osa-signin:lab` | The sign-in service with its approved settings, and the staff with their passkeys. This lab proposes the gateway there, and a second person approves it |
| [SP-030 API Security](../SP-030/) | image `osa-signin:lab` | The sign-in service with its approved settings. This lab proposes three applications there, and a second person approves them |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Ana Cody | Developer | `./lab as ana` | Open the portal and the old payroll, and request another application |
| Ravi Fyles | Developer | `./lab as ravi` | Open the portal and the old payroll, and request another application |
| Ines Steward | Service Owner | `./lab as ines` | Propose a change to what an application may request |
| Idris Badger | Identity Administrator | `./lab as idris` | Read the requests, propose settings and approve other people's. Idris has read-only access to the sign-in service itself |
| Noor Finch | Security Architect | `./lab as noor` | Approve settings, as the second person |
| Omar Vigil | Security Operations | `./lab as omar` | Read the alerts, end a person's sessions and disable an account |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `sso`, on every desk | The command `sso` is a browser on a computer that the company manages, with that person's passkey. OWN=1 in front of ./lab takes a computer of their own |
| The portal | `https://portal.osa.test:8443` | A web application that keeps its tokens on the server and calls the records API for whoever is signed in |
| The old payroll | `https://legacy-gateway.osa.test:8443` | An application that can't sign people in. The gateway does that, and signs a statement for each call |
| Approved settings | `https://code.osa.test:8443/identity/settings` | Each application, what it may ask for, the partners and the administrators' rights, as text that two people agree on |
| Alerts | `~/.osa-labs/evidence/sp-032/alerts.jsonl` | A new scope or partner with its approver, a change that went around the approval, and each use of an emergency account |

## Exercises

| Command | Expected result |
| --- | --- |
| `for p in ana ravi ines idris noor; do ./lab as $p office enrol; done` | A passkey and a spare key for each of them, made with the code on their phone |
| `./lab as ana sso open portal /records` | One sign-in with the passkey, and records that the portal fetched from the API for Ana |
| `./lab as ana sso session` | Session cookies that no script can read. The tokens are on the server |
| `OWN=1 ./lab as ana sso open portal` | The passkey is right and the computer isn't known, so the portal stays closed |
| `OWN=1 ./lab as ana sso open payroll` | The same refusal. The gateway has the same rules |
| `./lab as ana sso ask mail-helper mail.read "It would sort my mail for me" && ./lab as idris sso requests` | A request that waits for an identity administrator. Nobody can say yes to it alone |
| `./lab as ines sso propose travel add salaries.read "Travel shows the daily rate" && ./lab as noor sso approve last && sleep 8 && ./lab as omar sso alerts` | An alert that names the application, the scope, who asked and who approved |
| `./lab as idris sh -c 'openssl ecparam -name secp384r1 -genkey -noout \| openssl ec -pubout 2>/dev/null \| sso trust auditors https://login.auditors.example osa.test "They read the claims"' && ./lab as noor sso approve last` | The check on the change fails, so nobody can approve it |
| `./lab as ana sso open portal > /dev/null && ./lab as omar sso revoke ana` | Every session and token of Ana's ends. The list shows Ana's ways to sign in, to go through with them |
| `SAFE=1 ./lab as idris sso emergency 1 && sleep 12 && ./lab as omar sso alerts` | Two keys from the safe open the administration, and Omar has an alert |

With this lab up, [SP-010 Identity Management](../SP-010/) gives another answer to: Trust a new partner.

This lab also refuses the event of a scenario in [SP-010 Identity Management](../SP-010/): `partner-nobody-asked-for`. `./lab play` checks the refusal while both labs are up.

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| [Keycloak](https://github.com/keycloak/keycloak) | Sign-in service: OpenID Connect, passkeys and account provisioning | Apache-2.0 |
| nftables | Firewall between the network zones | part of Linux |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Users | `portal.osa.test` | 8443 | People open the staff portal |
| Users | `legacy-gateway.osa.test` | 8443 | People open the old payroll, through the gateway alone |
| Administration | `portal.osa.test` | 8443 | Identity administrators read which applications people asked for |
| `legacy-gateway.osa.test` | `payroll-old.osa.test` | 8443 | The gateway passes on who is signed in. No other machine reaches the old payroll |
| `sign-in-server.osa.test` | `portal.osa.test` | 8443 | The sign-in service says that a session has ended |
| `sign-in-server.osa.test` | `legacy-gateway.osa.test` | 8443 | The same |
| Administration | `code.osa.test` | 8443 | Identity administrators propose and approve settings, and the program that carries them out reads them |
| Security | `signin-config.osa.test` | 8443 | Security operations end somebody's sessions and tokens |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.50.90` | `signin-config.osa.test` | The program that keeps the sign-in service as two people approved it |
| `10.77.20.140` | `portal.osa.test` | The staff portal, which keeps its tokens on the server |
| `10.77.20.141` | `records-api.osa.test` | The API behind the portal. A token there needs its key |
| `10.77.20.142` | `legacy-gateway.osa.test` | The gateway where people sign in to the old payroll |
| `10.77.110.30` | `payroll-old.osa.test` | The old payroll, which believes any name it is given |

## Scenario: scope-too-wide

The travel application needs the daily rate. Ines asks for a scope that also opens every salary, and Noor approves it without a question. Omar hears that an application got a new scope, with the names of both people. Ines takes the scope back and Noor approves that. Travel keeps its other scopes, and sign-in works for everybody.

It plays a threat of the pattern: A token is used beyond its purpose. The event is a mistake.

`./lab play scope-too-wide` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play scope-too-wide event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play scope-too-wide --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 1 of 1 proofs held (alert 4 s, contained 11 s, normal work 11 s) | 0 of 1 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/scope-too-wide/event.json) and [`defence.json`](scenarios/scope-too-wide/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Ask for the scope | `ines` | The reason sounds right, and the scope is far wider than the reason | Register the application |  |
| Approve it | `noor` | Two people agreed, and neither looked at what the scope opens | Register the application | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | Each new scope raises one, also when two people approved it | Report sign-ins and changes | Time to the alert |
| Read what the application may ask for | `ines` | The daily rate needs none of the salaries. Ines owns the application and agrees | Register the application | Does this playbook fit? |
| Take the scope back | `ines` | A change like any other, with its reason | Register the application |  |
| Approve the change | `noor` | The second person | Register the application |  |
| Wait until it is live | `omar` | The sign-in service gets the new settings within seconds | Protect the identity provider | Time to containment |
| Open the portal | `ana` | Everybody signs in as before | Start a session | Time to normal work |
| Read the application's scopes again | `ines` | The travel application has the records and no salaries | Register the application | Proof |

Possible outcomes of the response:

- No alert came. Look at the settings program: did the change go live?
- Ask for help: this playbook doesn't fit. The application doesn't have this scope, or it's a wide scope that somebody needs. Ask Ines, who owns it, before you take anything away
- Call the owner of the sign-in service. A step failed, so people decide what comes next
- The application may do what it needs. Look whether it read a salary in the meantime, and give the daily rate a scope of its own

## Test coverage

The last run was on 2026-12-30: 70 of 70 checks passed. Of the pattern's 16 steps, 8 are tested in full and 8 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Protect the identity provider | in part | A hardware module for the signing keys, and a computer kept for administration alone |
| Register the application | in full |  |
| Turn off legacy sign-in | in part | Plain LDAP and NTLM, which nothing in the lab speaks yet |
| Request a sign-in | in full |  |
| Sign in with a passkey | in part | The same with a browser and a hardware key. A program that keeps the browser's rules stands in here |
| Check the device and the risk | in part | The device's own state, such as a missing update, and the risk of the sign-in |
| Accept a partner's sign-in | in full |  |
| Confirm the user's identity | in full |  |
| Start a session | in part | A real browser, with a hostile script in the page |
| Call the API | in full |  |
| Open a legacy application | in full |  |
| Pass on the user's identity | in part | Kerberos delegation, which a directory from Microsoft has |
| Report sign-ins and changes | in part | The SIEM, which SP-031's lab brings |
| Revoke sessions and tokens | in full |  |
| End the application sessions | in full |  |
| Restore sign-in after an outage | in part | The drill every 90 days |

## Notes

- The settings are in `identity/settings` on the code server. What somebody changes in Keycloak itself is put back within about ten seconds, with an alert. The check of the device and the emergency accounts are made by `setup.py`, and nothing watches those two yet.
- Once this lab is up, Idris can only look at the sign-in service. SP-010's own command for a new partner is refused then, and `sso trust` takes its place.
- A program stands in for the browser. It keeps the rules for passkeys and cookies, and it can't show what a real browser does with a hostile script.
- The certificate on a managed device is a file here. In production it sits in the device's security chip, and the device's state is checked as well.
- Put new keys in the safe after each use of an emergency account: delete `~/.osa-labs/sp-032/safe/emergency-1` and run `./lab up SP-032` again.
