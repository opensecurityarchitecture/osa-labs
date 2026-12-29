<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-026 PCI Full Environment

A payment page apart from the shop, card systems in a zone of their own, a token vault, a till with a card terminal and a bank outside. The shop of SP-008 sells, and never sees a card. The lab uses published test card numbers alone, and passing it isn't an assessment against PCI DSS.

It builds [SP-026 PCI Full Environment](https://www.opensecurityarchitecture.org/patterns/sp-026/) with OpenBao, PostgreSQL, Versity S3 Gateway, SPIRE and nftables.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 8 GB of free disk. The first run downloads about 600 MB.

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
| Lea | Customer | `./lab as lea` | Buy in the shop with `visit`, and pay on the payment page with `pci pay` |
| Paul | Manager | `./lab as paul` | Take a card payment at the counter, at the till with the terminal beside it |
| Ines | Service Owner | `./lab as ines` | Own the card systems: read the payments, refund one, and call the bank in an emergency. Ines sees tokens, and never a card number |
| Omar | Security Operations | `./lab as omar` | Read the alerts, and search twelve months of logs. Omar can't delete one |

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

## Network connections

The lab uses the zones of [the lab network](../../README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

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

## Test coverage

The last run was on 2026-12-29: 35 of 35 checks passed.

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
