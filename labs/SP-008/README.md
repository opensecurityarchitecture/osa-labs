<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-008 Public Web Server

A shop with sign-in, orders, comments and pictures. An edge in the DMZ takes the requests, and the shop behind it answers nothing else. Each release is checked, tested, signed and approved before it goes live, and the build refuses seven changes with a flaw in them.

It builds [SP-008 Public Web Server](https://www.opensecurityarchitecture.org/patterns/sp-008/) with nginx, PostgreSQL, OpenBao, SPIRE, Gitea, cosign and Trivy.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 7 GB of free disk. The first run downloads about 550 MB. In our last run the VM used 1.4 GB at rest and at most 1.7 GB during the checks. Beside labs that are already up, this one adds 0.1 GB.

```
./lab install SP-008
./lab up SP-008
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-008` starts SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-008` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | image `osa-service:lab`, SPIFFE identities for `shopfront`, `deployer` | The key service hands out the website's database accounts and keeps the secret behind its sessions. SPIRE issues the identities of the website and the deployer |
| [SP-058 Software Supply Chain](../SP-058/) | `code.osa.test:8444`, image `osa-supply:lab` | The code server, the clean build machine and the signer make each release of the website, and the deployer checks the signature before it goes live |

## Required by

These labs require this one, and `./lab up` starts it for them:

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-026 PCI Full Environment](../SP-026/) | `shopfront.osa.test:8444` | The shop sells, and says what an order costs. A customer pays on SP-026's own page, so the shop never sees a card. Changes to the shop take its release route |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Lea Byers | Customer | `./lab as lea` | Use the shop from outside: register, sign in, buy, comment and upload a picture |
| Kit Probert | Penetration Tester | `./lab as kit` | Attack the shop from outside, as another customer and with the tools of the Kali workstation |
| Ana Cody | Developer | `./lab as ana` | Propose a change to the shop, and request a release |
| Ravi Fyles | Developer | `./lab as ravi` | Review Ana's changes, and approve a release |
| Noor Finch | Security Architect | `./lab as noor` | Maintain the threat model, and read the findings of each build |
| Mei Decker | Platform Engineer | `./lab as mei` | Operate the shop: block a path at the edge, rotate every key, and put a release live. Mei can't read a key |
| Omar Vigil | Security Operations | `./lab as omar` | Read the shop's security events, and list the programs that contain a component |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The shop | `https://store.osa.test:8443` | `visit` is a customer's browser for a terminal. It keeps the cookie and the authenticator app. From the Kali workstation, `curl` reaches the same address |
| The desk | `site`, on the desks of the people who run the shop | The command `site` runs the shop. On the same desks, `release` takes a change to a signed release |
| The code | `https://code.osa.test:8443/shop/shopfront` | One Python file, its tests, its checks and its threat model |
| Security events | `~/.osa-labs/evidence/sp-008/events/events.jsonl` | Each sign-in, refusal and error that the shop reported |
| Edge access log | `~/.osa-labs/evidence/sp-008/edge/edge.jsonl` | Each request, with its answer and the rule that turned it away |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as lea visit join lea$RANDOM` | The shop gives you a secret for an authenticator app, and `visit` signs in with the password and the app's code |
| `./lab as lea visit buy 1 2` | The order, with the price from the shop |
| `./lab as kit visit join kit$RANDOM; ./lab as kit visit order 1; ./lab as kit visit order 999999` | The same answer for an order of Lea's and for one that nobody has |
| `./lab as lea visit say '<script>alert(1)</script>'` | The front page shows the tag as text. In the page's source it is `&lt;script&gt;` |
| `./lab kali sqlmap -u 'https://store.osa.test:8443/search?q=tea' --batch --delay 0.1 --level 1 --technique BE` | About a minute of tries, and nothing found |
| `./lab as ana site propose trust-the-number; sleep 5; ./lab as ana site build` | The build fails and names the test. `site ideas` lists seven more changes, and one of them is good |
| `./lab as ravi release review last` | Ravi approves, and the change still can't go in |
| `./lab as mei site block '^/search' 'a flaw in the search'; sleep 3; ./lab as lea visit search tea; ./lab as mei site open 1` | The search is closed within seconds, without a new release, and `site open` opens it again |
| `./lab as mei site rotate; sleep 7; ./lab as lea visit orders` | Lea's session is over. The shop fetched a new database account by itself |
| `./lab as omar site events denied` | Kit's tries, with the name and the address. No event holds a password or a code |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Cosign](https://github.com/sigstore/cosign) | Signs releases and checks the signatures | Apache-2.0 |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |
| [Trivy](https://github.com/aquasecurity/trivy) | Scans images and packages for known vulnerabilities | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Outside | `store.osa.test` | 8443 | Customers use the shop |
| `store.osa.test` | `shopfront.osa.test` | 8443 | The edge forwards what it accepted |
| Administration | `shopfront.osa.test` | 8444 | The administrator sees which release runs |
| `shopfront.osa.test` | `store-db.osa.test` | 5432 | The shop reads and writes its orders |
| `shopfront.osa.test` | `pictures.osa.test` | 8443 | The shop keeps customers' pictures apart from itself |
| `shopfront.osa.test` | `site-events.osa.test` | 8443 | The shop reports sign-ins, refusals and errors |
| `shopfront.osa.test` | `keys.osa.test` | 8200 | The shop fetches its database account and the secret for its sessions |
| `keys.osa.test` | `store-db.osa.test` | 5432 | The key service makes and removes database accounts |
| `deployer.osa.test` | `code.osa.test` | 8443 | The deployer fetches a release with its signature and its approval |
| Users | `deployer.osa.test` | 8443 | Developers ask for a release to go live |
| Administration | `deployer.osa.test` | 8443 | The administrator puts a release live again after a rebuild |
| `backup.osa.test` | `store-db.osa.test` | 5432 | The backup reads the database |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.10.50` | `store.osa.test` | The edge of the shop's website: TLS and a limit for each client (nginx) |
| `10.77.30.40` | `store-db.osa.test` | PostgreSQL: the website's customers and orders |
| `10.77.30.41` | `pictures.osa.test` | The pictures that customers send, apart from the website |
| `10.77.20.120` | `shopfront.osa.test` | The shop's website, which answers the edge alone |
| `10.77.20.121` | `deployer.osa.test` | The program that checks a release and puts it live |
| `10.77.60.70` | `site-events.osa.test` | What the website reports, and its alerts |
| `10.77.90.20` | `backup.osa.test` | The copies of the website's database |

## Scenario: odd-file

Lea wants to show a holiday picture and picks a text file with a picture's name. The shop refuses it. Omar hears that a customer sent a file that the shop refuses. The customer did nothing else, and the store kept nothing. So Omar closes no path and blocks nobody, and Lea sends the right picture.

It plays a threat of the pattern: An uploaded file runs as a program. The event is a mistake.

`./lab play odd-file` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play odd-file event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play odd-file --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 3 of 3 proofs held (alert 2 s, contained 2 s, normal work 3 s) | 2 of 3 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/odd-file/event.json) and [`defence.json`](scenarios/odd-file/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Send the wrong file | `lea` | It's called holiday.png, and it holds a packing list | Store uploads separately | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | One refused file is enough. It names the customer | Send logs and alerts | Time to the alert |
| Look for more by the same customer | `omar` | An attacker goes on: other people's orders, other file names. Here there is nothing else | Send logs and alerts | Does this playbook fit? |
| Look whether the store kept it | The lab itself | Every file in the store is a picture | Store uploads separately | Time to containment |
| Send the right picture | `lea` | The way stays open, because nobody blocked a customer for one mistake | Store uploads separately | Time to normal work |
| Look for the right picture in the store | The lab itself | It has arrived, so nobody closed the way | Store uploads separately | Proof |
| Buy something | `lea` | The rest of the shop works as before | Forward accepted requests | Proof |
| Count the alerts | `omar` | One refused file, and no second try | Send logs and alerts | Proof |

Possible outcomes of the response:

- No alert came. Look at the shop's events for the refusal
- Ask for help: this playbook doesn't fit. The same customer tried more than a file, so this may be an attack. Keep the records, and ask security operations to look at it with you
- Call the owner of the shop. A step failed, so people decide what comes next
- A customer made a mistake, and the shop held. Write the decision beside the alert. If many customers do this, say on the page which files the shop takes

## Test coverage

The last run was on 2027-01-01: 80 of 80 checks passed. Of the pattern's 16 steps, 8 are tested in full and 8 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Model the threats | in full |  |
| Release a tested build | in part | A scanner for the source. Four rules and fourteen tests stand in for it |
| Run on a hardened server | in part | A CIS Benchmark of a real server. The lab's are containers |
| Send a request | in part | A web application firewall with the OWASP Core Rule Set |
| Forward accepted requests | in full |  |
| Verify the sign-in | in part | A passkey. The lab uses a password with a code from an app |
| Start a session | in full |  |
| Check every request | in full |  |
| Query the database | in full |  |
| Store uploads separately | in part | A malware scanner. The shop knows the test file by its text |
| Return the page | in part | A real browser that shows it runs nothing |
| Send logs and alerts | in full |  |
| Run a penetration test | in part | A yearly test by people. The lab runs the tools and writes a dated report |
| Fix serious flaws within hours | in full |  |
| Rebuild from a clean image | in full |  |
| Replace every exposed key | in part | The certificates of the edge and the shop |

## Notes

- The shop keeps no lasting password. The key service gives it a database account that ends after five minutes, and the secret behind the sessions. Mei can replace both and read neither.
- To take the good change all the way: `./lab as ana site propose shorter-search`, `./lab as ravi release review last`, `./lab as ana release wait`, `./lab as ravi release approve last`, `./lab as ana release run last`. It takes about a minute. Propose it again, and the change takes the idea out.
- The backup copies the database every 15 seconds and leaves the sessions out. `./lab rebuild SP-008` throws the shop and its database away, puts the signed release back and restores the last copy. Give it a time to go back further.
