<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-008 Public Web Server

A shop with sign-in, orders, comments and pictures. An edge in the DMZ takes the requests, and the shop behind it answers nothing else. Each release is checked, tested, signed and approved before it goes live, and the build refuses seven changes with a flaw in them.

It builds [SP-008 Public Web Server](https://www.opensecurityarchitecture.org/patterns/sp-008/) with nginx, PostgreSQL, OpenBao, SPIRE, Gitea, cosign and Trivy.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 7 GB of free disk. The first run downloads about 550 MB.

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
| Lea | Customer | `./lab as lea` | Use the shop from outside: register, sign in, buy, comment and upload a picture |
| Kit | Penetration Tester | `./lab as kit` | Attack the shop from outside, as another customer and with the tools of the Kali workstation |
| Ana | Developer | `./lab as ana` | Propose a change to the shop, and request a release |
| Ravi | Developer | `./lab as ravi` | Review Ana's changes, and approve a release |
| Noor | Security Architect | `./lab as noor` | Maintain the threat model, and read the findings of each build |
| Mei | Platform Engineer | `./lab as mei` | Operate the shop: block a path at the edge, rotate every key, and put a release live. Mei can't read a key |
| Omar | Security Operations | `./lab as omar` | Read the shop's security events, and list the programs that contain a component |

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

## Network connections

The lab uses the zones of [the lab network](../../README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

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

## Test coverage

The last run was on 2026-12-29: 80 of 80 checks passed.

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
