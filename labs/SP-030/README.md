<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-030 API Security

An API for a shop's orders, from its contract to its alerts. One file says who may use each operation and whose records it opens. The gateway, the service and the build all hold calls to that file.

It builds [SP-030 API Security](https://www.opensecurityarchitecture.org/patterns/sp-030/) with nginx, Squid, PostgreSQL, Keycloak, Gitea and SPIRE.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 6 GB of memory and 9 GB of free disk. The first run downloads about 950 MB.

```
./lab install SP-030
./lab up SP-030
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-030` starts SP-010, SP-032, SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-030` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-032 Modern Authentication](../SP-032/) | image `osa-signin:lab` | The sign-in service with its approved settings. This lab proposes three applications there, and a second person approves them |
| [SP-010 Identity Management](../SP-010/) | `login.osa.test:8443`, `people.osa.test:8443` | The customers with their passkeys, and the service desk |
| [SP-057 Workload Identity and Secrets](../SP-057/) | SPIFFE identities for `api`, `orders-api`, `api-config` | SPIRE issues the identities of the gateway, the service and the program that keeps the contract. The lab's certificate authority signs the rest |
| [SP-058 Software Supply Chain](../SP-058/) | `code.osa.test:8444`, `code.osa.test:8443` | The code server holds the contract, a second person approves each change, and its build machine tries every refusal |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Lea | Customer | `./lab as lea` | Use the shop's app on a phone: place orders, read their own, and ask for a picture or a rate |
| Tom | Supplier Engineer | `./lab as tom` | Report that an order has left the warehouse, through a program with a key of its own |
| Ana | Developer | `./lab as ana` | Propose a change to the API's contract or code |
| Ravi | Developer | `./lab as ravi` | Approve somebody else's change, once the build has passed every refusal test |
| Ines | Service Owner | `./lab as ines` | Approve somebody else's change, and compare the register with the gateway. Ines owns the API |
| Omar | Security Operations | `./lab as omar` | Read the API's calls and alerts, and revoke the tokens of a client or a person |
| Kit | Penetration Tester | `./lab as kit` | Attack the API from outside, with a token copied from Lea's phone |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `api`, on every desk | The command `api` is the shop's app, the warehouse's program or the tool for the contract. It depends on whose desk it is |
| The API | `https://api.osa.test:8443/v2` | nginx checks each call in its JavaScript module, against the contract, and passes it on with a statement of its own |
| The contract | `https://code.osa.test:8443/apis/orders` | An OpenAPI file that says who may use each operation and whose records it opens, with the code and the tests beside it |
| API call log | `~/.osa-labs/evidence/sp-030/calls/calls.jsonl` | Each call with its client, person, operation, record and decision |
| Alerts | `~/.osa-labs/evidence/sp-030/alerts.jsonl` | Records read one after another, repeated refusals, a day's limit, an address that the API wouldn't fetch, and a contract that nobody approved |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as lea api enrol && ./lab as lea api buy tea 1 "For the office"` | Lea makes a passkey, the app signs in with it, and an order is placed |
| `./lab as lea api order 1; ./lab as lea api order 2` | One of the two belongs to Milo, and the answer looks the same as for an order that doesn't exist. Omar's record tells them apart |
| `./lab as lea api refund 1; ./lab as omar api calls 1` | A refusal for Lea, and the reason in Omar's record |
| `./lab as kit api stolen GET /v2/orders` | Kit has the token and not the key that it goes with, so it opens nothing |
| `./lab as lea api orders 1 > /dev/null; ./lab as lea api again` | The same bytes a second time are refused, since each proof of the key works once |
| `./lab as lea api call POST /v2/orders '{"product": "tea", "quantity": 1, "deliver_to": "Lea", "total": 1}'` | The gateway refuses the call before the service sees it |
| `./lab as lea api picture 2 http://169.254.169.254/latest/meta-data/; ./lab as lea api picture 1 http://169.254.169.254/latest/meta-data/; sleep 4; ./lab as omar api alerts` | The proxy refuses it, and Omar has an alert with the person and the client |
| `./lab as ana api propose one-line-less "One query less" && ./lab as ravi api approve last; ./lab as ana api withdraw $(./lab as ravi api checks last \| grep -o '"change": [0-9]*' \| grep -o '[0-9]*')` | The build tries to read somebody else's order, gets it, and fails. Nobody can approve the change |
| `./lab as ines api routes` | Every operation with its rule, the owner and the end date, and no operation that only one side knows |
| `./lab as kit api try GET /v1/orders` | The old path leads nowhere |
| `./lab as lea api orders 1 > /dev/null; ./lab as omar api revoke client shop-app; ./lab as lea api orders 1; ./lab as omar api allow client shop-app` | The app's token stops at the gateway at once, and nobody can sign in with the app until Omar opens it again |

## Network connections

The lab uses the zones of [the lab network](../../README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Outside | `api.osa.test` | 8443 | Customers' phones and the warehouse's system call the API |
| Users | `api.osa.test` | 8443 | The help desk's application calls the API for whoever is signed in |
| `api.osa.test` | `orders-api.osa.test` | 8443 | The gateway passes a call on, with a statement that it signed. No other machine does |
| `orders-api.osa.test` | `api-db.osa.test` | 5432 | The orders API reads and writes orders |
| `orders-api.osa.test` | `egress-proxy.osa.test` | 3128 | The only way out for the orders API |
| `egress-proxy.osa.test` | `supplier.labs.test` | 8443 | A supplier on the proxy's list |
| `api-config.osa.test` | `api.osa.test` | 8444 | The approved contract goes to the gateway |
| `api-config.osa.test` | `orders-api.osa.test` | 8443 | The same contract goes to the service |
| Users | `api-config.osa.test` | 8443 | The people who build and own the API compare the register with the gateway |
| Security | `api.osa.test` | 8444 | Security operations take back a client's tokens, or a person's |

## Test coverage

The last run was on 2026-12-29: 71 of 71 checks passed.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Define and test access rules | in full |  |
| Register the API | in full |  |
| Harden and patch the gateway | in part | A critical fix that is in within hours, and a list of the websites that a browser may call from |
| Approve each client | in part | An agreement with each client's owner |
| Get a short-lived token | in part | A real phone, whose security chip keeps the key |
| Check the token and the limits | in full |  |
| Forward accepted requests | in full |  |
| Check each operation and record | in full |  |
| Limit each business function | in part | A second factor above the limit |
| Read only the fields needed | in full |  |
| Restrict outbound calls | in full |  |
| Call an external API | in full |  |
| Return the permitted fields | in full |  |
| Report unusual calls | in part | The SIEM, which SP-031's lab brings |
| Retire the old version | in part | A name server that has forgotten the old name, which SP-016's lab brings |
| Revoke the stolen token | in full |  |

## Notes

- `gateway/gateway.js` is small enough to read, and it does what an API gateway product does with its configuration. Look at how it finds a field by name: in JavaScript `body["__proto__"]` finds something in every object, and the first draft let such a field through.
- The gateway signs a short statement for each call, after the IETF's draft for transaction tokens. Keycloak can exchange a token as well (RFC 8693), but it exchanges a token that is bound to a key only for the client that holds the key, and the gateway doesn't.
- Seven changes wait in `./lab as ana api ideas`. Six carry a flaw that is common in APIs, and the build finds each one. Take the test that finds a flaw out of `apis/tests.py` in a copy of your own, to see what it was there for.
- A merged contract goes live by itself. A change to the service's code needs the signed release of SP-008's lab, which this lab leaves out: the service runs the code in this folder.
- A program stands in for the phone. It keeps the rules for passkeys and it has the app's key in a file. A phone has the key in its security chip.
- The supplier is a container of this lab. It gives a wrong answer when you ask for one: the currencies XXA, XXB and XXC, and the paths `/elsewhere`, `/large`, `/slow` and `/page`.
