<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-026 PCI Full Environment

A payment page apart from the shop, card systems in a zone of their own, a token vault, a till with a card terminal and a bank outside. The shop of SP-008 sells, and never sees a card. The lab uses published test card numbers alone, and passing it isn't an assessment against PCI DSS.

It builds [SP-026 PCI Full Environment](https://www.opensecurityarchitecture.org/patterns/sp-026/) with OpenBao, PostgreSQL, Versity S3 Gateway, SPIRE and nftables.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 8 GB of free disk. The first run downloads about 600 MB. In our last run the VM used 1.6 GB at rest and at most 2.1 GB during the checks. Beside labs that are already up, this one adds 0.2 GB.

```
./lab install SP-026
./lab up SP-026
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-026` starts SP-008, SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-026` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-008 Public Web Server](../SP-008/) | `shopfront.osa.test:8444` | The shop sells, and says what an order costs. A customer pays on SP-026's own page, so the shop never sees a card. Changes to the shop take its release route |
| [SP-057 Workload Identity and Secrets](../SP-057/) | `keys.osa.test:8200`, SPIFFE identities for `checkout`, `counter`, `card-payments`, `vault`, `card-log`, `page-watch` | The key service stands in for the hardware module: its keys can't be taken out, and two custodians set them up. SPIRE issues the identities of the payment programs |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Lea Byers | Customer | `./lab as lea` | Buy in the shop with `visit`, and pay on the payment page with `pci pay` |
| Paul Reeve | Manager | `./lab as paul` | Take a card payment at the counter, at the till with the terminal beside it |
| Ines Steward | Service Owner | `./lab as ines` | Own the card systems: read the payments, refund one, and call the bank in an emergency. Ines sees tokens, and never a card number |
| Omar Vigil | Security Operations | `./lab as omar` | Read the alerts, and search twelve months of logs. Omar can't delete one |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The payment page | `https://checkout.osa.test:8443/pay/1` | The page for order 1 of the shop. `pci pay` follows the page's policy as a browser does, and says which scripts ran |
| The desk | `pci`, on every desk | The command `pci` pays, takes a card at the counter, reads the payments, calls the bank and searches the records |
| Till log | `~/.osa-labs/evidence/sp-026/till/till.jsonl` | Everything the till ever receives. The card is in there, sealed by the terminal |
| Alerts | `~/.osa-labs/evidence/sp-026/log/alerts.jsonl` | What the card log thinks a person should see |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as lea visit join lea$RANDOM; ./lab as lea visit buy 1 2; ./lab as lea pci pay 1` | The shop takes the order, and the payment page takes the card. Pay for order 1 again and the page says that it's paid |
| `./lab as lea visit buy 2 1; ./lab as lea pci pay 2 --pence 1` | The payment service asks the shop what order 2 costs, and refuses |
| `./lab as paul pci tap 480; tail -n 1 ~/.osa-labs/evidence/sp-026/till/till.jsonl` | A payment, and a till that has seen the amount and a sealed message |
| `./lab as paul pci tap 480 --serial T-9999` | A refusal, and an alert for Omar |
| `docker exec osa-sp-026-vault-db-1 psql -U postgres vault -c 'SELECT * FROM card'` | A token, the last four digits, and ciphertext |
| `./lab scan` | It reads the databases, logs and backups of every lab that is up |
| `./lab as ines pci refund PAY-1; ./lab as omar pci log find 'card number read'` | The payment service reads the number once more for the bank, and the vault writes down who asked and why |
| `./lab as ines pci breach 'an exercise: card numbers may be out'` | The bank's answer, a case number and how long it took |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| nftables | Firewall between the network zones | part of Linux |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |
| [Versity S3 Gateway](https://github.com/versity/versitygw) | S3 storage with object lock, for records that nobody may change | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Outside | `checkout.osa.test` | 8443 | Customers open the payment page |
| `checkout.osa.test` | `card-payments.osa.test` | 8443 | The payment page passes a card on |
| `counter.osa.test` | `card-payments.osa.test` | 8443 | The till passes a terminal's sealed message on |
| Administration | `card-payments.osa.test` | 8443 | The service owner reads the payments and refunds one, from an administrator's workstation |
| `card-payments.osa.test` | `shopfront.osa.test` | 8444 | The payment service asks the shop what an order costs |
| `card-payments.osa.test` | `bank.osa.test` | 8443 | The payment service asks the bank |
| Card systems | `keys.osa.test` | 8200 | The vault and the payment service use keys that never leave the key service |
| `keys.osa.test` | `vault-db.osa.test` | 5432 | The key service makes and removes the vault's database accounts |
| Card systems | `card-log.osa.test` | 8443 | The vault and the payment service send their records |
| `checkout.osa.test` | `card-log.osa.test` | 8443 | The payment page sends its records |
| `counter.osa.test` | `card-log.osa.test` | 8443 | The till sends its records |
| Security | `card-archive.osa.test` | 8443 | The card log writes to its store, and an analyst searches it |
| `page-watch.osa.test` | `checkout.osa.test` | 8443 | The page watch reads the payment page as a customer gets it |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `203.0.113.60` | `bank.osa.test` | The bank that approves a card payment, with a certificate authority of its own |
| `10.77.10.60` | `checkout.osa.test` | The payment page, apart from the shop |
| `10.77.70.80` | `counter.osa.test` | The till at the counter, with a card terminal beside it |
| `10.77.80.10` | `card-payments.osa.test` | The payment service |
| `10.77.80.20` | `vault.osa.test` | The token vault, the one place with card numbers |
| `10.77.80.21` | `vault-db.osa.test` | The vault's database, which holds them encrypted (PostgreSQL) |
| `10.77.60.80` | `card-log.osa.test` | The card log: every record of the payment programs comes in here |
| `10.77.60.81` | `page-watch.osa.test` | The program that compares the payment page with its inventory of scripts |
| `10.77.90.30` | `card-archive.osa.test` | Versity S3 Gateway: the card log's store, where a record stays for twelve months |

## Scenario: card-in-a-log

Somebody leaves a debug setting on, and the payment program writes a whole card number into its record. The number is a published test card. The card log refuses the record and tells Omar which program sent it. A scan finds the place where the number lies. The record goes back in with the last four digits alone, and a second scan finds nothing.

It plays a threat of the pattern: Card data is stored in unknown places. The event is a mistake.

`./lab play card-in-a-log` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play card-in-a-log event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play card-in-a-log --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 1 of 1 proofs held (alert 1 s, contained 25 s, normal work 26 s) | 0 of 1 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/card-in-a-log/event.json) and [`defence.json`](scenarios/card-in-a-log/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| A record holds a card number | The lab itself | The card log refuses it, and the program keeps the refused record in a file of its own | Encrypt the stored card number | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It names the program, and leaves the number out | Send logs to a separate store | Time to the alert |
| Look for every copy | The lab itself | The scan reads the databases, logs, backups and program output of all labs. It prints the place and the last four digits | Map where card data goes, Scan, test and patch | Does this playbook fit? |
| Mask the record and remove the copy | The lab itself | The payment team's work, which the lab does for them. The debug setting is off again | Keep less card data | Time to containment |
| Find the masked record in the log | `omar` | The program's records arrive again, with the last four digits | Send logs to a separate store | Time to normal work |
| Look for every copy again | The lab itself | No card number is left anywhere | Map where card data goes, Keep less card data | Proof |

Possible outcomes of the response:

- No alert came. Look at the check for card numbers at the card log
- Ask for help: this playbook doesn't fit. The scan doesn't find the copy where this playbook expects it. Ask the payment team before anybody deletes a file, since it could be the evidence
- Call the service owner. A step failed, so people decide what comes next
- No card number is left outside the vault. Check whether the security code was stored too, and whether anybody read the file. If so, call the bank

## Test coverage

The last run was on 2026-12-30: 35 of 35 checks passed. Of the pattern's 16 steps, 5 are tested in full and 9 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Map where card data goes | in part | The yearly review with its diagrams, and card numbers on paper |
| Keep less card data | in part | The list of who does what at each provider |
| Isolate the card systems | in full |  |
| Enter the card number | in part | A real browser. The lab's own follows the page's policy the way a browser does |
| Send the payment | in full |  |
| Tap or insert the card | in part | A reader that the PCI council approved. The lab's is a program |
| Request the bank's approval | in part | A PIN, and a real bank |
| Encrypt the stored card number | in full |  |
| Keep keys in secure hardware | in part | A hardware module. The lab's key service is software with the same rules |
| Replace card numbers with tokens | in full |  |
| Single access route | not tested | The gateway, which SP-037's lab builds |
| Make approved changes | not tested | Changes to the payment programs. SP-008's lab takes those to the shop through a review and a signature |
| Send logs to a separate store | in full |  |
| Investigate unusual activity | in part | A sign-in at an odd hour, and a person who looks the same day |
| Scan, test and patch | in part | The scan by an approved vendor, and the fix of a flaw in the payment programs |
| Notify the bank immediately | in part | A person at a bank, and the card schemes |

## Notes

- Every card number here is a published test number that no bank ever issued: 4111 1111 1111 1111, 5555 5555 5555 4444 and 3782 822463 10005. Keep real cards out of the lab.
- The key service stands in for a hardware security module. It follows the same rules, and it's software. Nia and Sol, the custodians of SP-057, set its keys up together, and neither can do it alone.
- To see the payment page watched: add a script to `{lab}/sp-026/page/pay.html`, wait ten seconds and read Omar's alerts. `./lab up SP-026` puts the page right.
