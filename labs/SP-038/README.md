<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-038 Vulnerability Management and Patching

A small company of eight systems, a flaw that becomes news, and a clock. A reader finds out which system comes first, blocks the attack within minutes, sends the fix through a test ring, and proves it with a clean look at what runs.

It builds [SP-038 Vulnerability Management and Patching](https://www.opensecurityarchitecture.org/patterns/sp-038/) with Alpine's apk and SPIRE.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 2 GB of memory and 3 GB of free disk. The first run downloads about 400 MB. In our last run the VM used 1.4 GB at rest and at most 1.5 GB during the checks. Beside labs that are already up, this one adds 0.4 GB.

```
./lab install SP-038
./lab up SP-038
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-038` starts SP-057 first. `./lab test` runs the checks of both labs, and `./lab test SP-038` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | image `osa-service:lab`, SPIFFE identities for `patch`, `findings`, `scanner`, `greeting`, `web-1`, `web-2`, `app-1`, `app-2`, `app-3`, `ring-1`, `ring-2` | SPIRE issues the identities of the patch service, the findings platform, the scanner, the filter and every system. The lab's certificate authority signs the rest |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Grace Sealey | Security Manager | `./lab as grace` | Set the fix times, which the platform then holds everybody to |
| Omar Vigil | Security Operations | `./lab as omar` | Read the alerts, find every system with a flaw, and stop an attack at the web filter. Omar can't send an update |
| Mei Decker | Platform Engineer | `./lab as mei` | Fetch updates, ask for a rollout, and give a system that the scanner found an owner. Mei can't approve a rollout |
| Ines Steward | Service Owner | `./lab as ines` | Approve a rollout, and ask for an exception for a system of their own |
| Noor Finch | Security Architect | `./lab as noor` | Approve a rollout when Ines is away |
| Paul Reeve | Manager | `./lab as paul` | Approve an exception, with an end within 90 days |
| Lea Byers | Customer | `./lab as lea` | Open the greeting from outside, as a customer does |
| Ana Cody | Developer | `./lab as ana` | Sit at an office computer and knock on other systems' ports |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `patches`, on the desks of everybody in this lab | The command `patches` signs in to the findings platform and the patch service with that person's certificate |
| The greeting | `https://greeting.osa.test:8443/hello` | A small web page on two servers, behind a web filter. Its program has the flaw |
| Alerts | `~/.osa-labs/evidence/sp-038/alerts.jsonl` | What the platform told whom, and each finding that closed |
| Copies of disks | `~/.osa-labs/evidence/sp-038/copies` | A copy of each system from before an urgent fix, for whoever looks for signs of a break-in |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as mei patches list` | The same flaw on seven systems. The two on the internet have five days, and the others have fourteen. Once somebody attacks it, all seven have four hours |
| `./lab as omar patches where lab-greeting 1.4.0` | Every system with that version. With a list of parts for each system, a new flaw takes one search |
| `./lab as mei patches fetch 1.6.0` | It stays out, and Omar hears of it |
| `./lab as mei patches fetch 1.5.0; ./lab as mei patches roll 1.5.0 'I am in a hurry'; ./lab as mei patches approve last` | Mei asks, and somebody else has to say yes |
| `./lab as ana patches knock press 8443; ./lab as ana patches knock press 22` | One port is open, for printing labels. No update will come for this machine, so nothing else reaches it |
| `./lab as omar patches block LAB-2026-0101 'An exercise'; ./lab as mei patches except 3 400 LAB-2026-0101 'We are busy'` | An exception ends within 90 days, and it needs a rule that blocks the attack today |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Alpine's apk](https://gitlab.alpinelinux.org/alpine/apk-tools) | Makes, signs, checks and installs packages | GPL-2.0-only |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Outside | `greeting.osa.test` | 8443 | Customers open the greeting, through the web filter |
| `patch.osa.test` | `maker.labs.test` | 8443 | The patch service fetches updates. No other system may |
| `findings.osa.test` | `feeds.labs.test` | 8443 | The news of flaws |
| `greeting.osa.test` | `findings.osa.test` | 8443 | The filter reads its rules |
| Administration | `findings.osa.test` | 8443 | Administrators read the findings, and the patch service says how each rollout goes |
| Users | `findings.osa.test` | 8443 | Owners, the security manager and the risk owner |
| Users | `patch.osa.test` | 8443 | The second person approves a rollout |
| Security | `patch.osa.test` | 8443 | Security operations follow a rollout |
| Users | `press.osa.test` | 8443 | Office computers print labels. Every other port of the old press stays shut |
| `web-1.osa.test` | `patch.osa.test` | 8443 | Asks which version it should have, and fetches it |
| `web-1.osa.test` | `findings.osa.test` | 8443 | Reports what is installed and what runs |
| `web-2.osa.test` | `patch.osa.test` | 8443 | Asks which version it should have, and fetches it |
| `web-2.osa.test` | `findings.osa.test` | 8443 | Reports what is installed and what runs |
| `app-1.osa.test` | `patch.osa.test` | 8443 | Asks which version it should have, and fetches it |
| `app-1.osa.test` | `findings.osa.test` | 8443 | Reports what is installed and what runs |
| `app-2.osa.test` | `patch.osa.test` | 8443 | Asks which version it should have, and fetches it |
| `app-2.osa.test` | `findings.osa.test` | 8443 | Reports what is installed and what runs |
| `app-3.osa.test` | `patch.osa.test` | 8443 | Asks which version it should have, and fetches it |
| `app-3.osa.test` | `findings.osa.test` | 8443 | Reports what is installed and what runs |
| `ring-1.osa.test` | `patch.osa.test` | 8443 | Asks which version it should have, and fetches it |
| `ring-1.osa.test` | `findings.osa.test` | 8443 | Reports what is installed and what runs |
| `ring-2.osa.test` | `patch.osa.test` | 8443 | Asks which version it should have, and fetches it |
| `ring-2.osa.test` | `findings.osa.test` | 8443 | Reports what is installed and what runs |
| `scanner.osa.test` | `web-1.osa.test` | 8443 | The scanner looks at this address, whether a list has a system there or not |
| `scanner.osa.test` | `web-2.osa.test` | 8443 | The scanner looks at this address, whether a list has a system there or not |
| `scanner.osa.test` | `app-1.osa.test` | 8443 | The scanner looks at this address, whether a list has a system there or not |
| `scanner.osa.test` | `app-2.osa.test` | 8443 | The scanner looks at this address, whether a list has a system there or not |
| `scanner.osa.test` | `app-3.osa.test` | 8443 | The scanner looks at this address, whether a list has a system there or not |
| `scanner.osa.test` | `ring-1.osa.test` | 8443 | The scanner looks at this address, whether a list has a system there or not |
| `scanner.osa.test` | `ring-2.osa.test` | 8443 | The scanner looks at this address, whether a list has a system there or not |
| `scanner.osa.test` | `new-1.osa.test` | 8443 | The scanner looks at this address, whether a list has a system there or not |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `203.0.113.100` | `maker.labs.test` | A software maker's site, with signed updates |
| `203.0.113.101` | `feeds.labs.test` | The news of flaws: the records, the flaws under attack, and the scores |
| `10.77.10.90` | `web-1.osa.test` | The greeting on the web, first copy |
| `10.77.10.91` | `web-2.osa.test` | The greeting on the web, second copy |
| `10.77.10.92` | `greeting.osa.test` | The web filter in front of both copies |
| `10.77.20.64` | `app-1.osa.test` | Greets the staff at the till |
| `10.77.20.65` | `app-2.osa.test` | Greets the staff in the stockroom |
| `10.77.20.66` | `app-3.osa.test` | Greets the staff in the office |
| `10.77.20.67` | `new-1.osa.test` | A server that somebody started and told nobody about |
| `10.77.100.70` | `ring-1.osa.test` | A test system that gets every update first |
| `10.77.100.71` | `ring-2.osa.test` | The other test system |
| `10.77.110.70` | `press.osa.test` | The label press, whose maker is gone |
| `10.77.50.95` | `patch.osa.test` | The patch service, which checks each update and sends it out in stages |
| `10.77.60.105` | `findings.osa.test` | The systems, their flaws, the fix times and the exceptions |
| `10.77.60.106` | `scanner.osa.test` | The scanner |

## Scenario: flaw-under-attack

A flaw that everybody knew becomes news again: attackers use it now. It is on seven systems, and two of them face the internet. Omar hears which system comes first and stops the attack at the web filter. Mei sends the fix through the test systems, with a copy of each disk from before. The findings close when the mended version runs, and then the rule at the filter can go.

It plays a threat of the pattern: A known flaw is used on an internet-facing system. The event is a fault.

`./lab play flaw-under-attack` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play flaw-under-attack event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play flaw-under-attack --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 2 of 2 proofs held (alert 8 s, contained 12 s, normal work 44 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/flaw-under-attack/event.json) and [`defence.json`](scenarios/flaw-under-attack/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The feeds say that the flaw is under attack | The lab itself | It is a line in a list, at an hour that nobody chose | Collect news of new flaws | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It names the system, its owner and the time that is left | Alert the on-call team | Time to the alert |
| See which systems have it | `omar` | One search for the version, over every system | Match flaws to systems | Does this playbook fit? |
| Stop the attack at the web filter | `omar` | The rule was agreed in advance, so nobody has to be asked at night | Block the attack within minutes |  |
| Try the attack from outside | `lea` | A harmless copy of it. The filter reads its rules every two seconds | Block the attack within minutes | Time to containment |
| Open the greeting as a customer | `lea` | The rule stops the attack and nobody else | Block the attack within minutes |  |
| Fetch the update | `mei` | The patch service keeps it only with the maker's signature | Fetch the signed update |  |
| Ask for the rollout | `mei` | With a copy of each disk from before, since somebody may have used the flaw already | Approve the rollout |  |
| Approve the rollout | `ines` | Nobody sends a program to every system alone | Approve the rollout |  |
| Wait until every system runs it | `mei` | The test systems first, then one real one, then the rest | Fix in stages, within hours | Time to normal work |
| Read the findings again | `omar` | They closed by themselves, once the agents and the scanner had both seen the mended version run | Rescan to prove the fix | Proof |
| Take the rule away | `omar` | It has done its work, and a forgotten rule hides the next mistake | Block the attack within minutes |  |
| Try the attack once more | `lea` | The filter lets it through, and the program itself refuses it | Rescan to prove the fix | Proof |

Possible outcomes of the response:

- No alert came. Look at the news on the platform: patches news
- Ask for help: this playbook doesn't fit. None of our systems on the list has this version. Ask who keeps the list whether something is missing from it
- Call the service owner. A step failed. The rule at the web filter stays until people decide what comes next
- The flaw is gone from every system. Read the copies of the disks for calls that used the flaw before the rule stood

## Scenario: forgotten-system

Somebody starts a server for a project and tells nobody. It has an old version with a known flaw, and the password that it was sold with. The scanner finds the server. Mei asks around, and the server gets an owner. Its findings have been there since the first scan, and now they have somebody to go to. The owner has it switched off until it stands on an approved build.

It plays a threat of the pattern: A system nobody listed stays unpatched. The event is a mistake.

`./lab play forgotten-system` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play forgotten-system event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play forgotten-system --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 2 of 2 proofs held (alert 8 s, contained 9 s, normal work 10 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/forgotten-system/event.json) and [`defence.json`](scenarios/forgotten-system/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| A server starts | The lab itself | It answers on the network at once. No list has it, and no update reaches it | Record every system and owner | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | The scanner also looks at addresses that no list has | Record every system and owner | Time to the alert |
| See what the scanner found on it | `omar` | The flaw, and the password from the factory | Scan every system for flaws | Does this playbook fit? |
| Give it an owner | `mei` | Mei asked the teams. The server is for a project of Ines | Record every system and owner |  |
| Switch it off | The lab itself | Ines agrees. The project can wait until the server stands on an approved build | Isolate unsupported systems | Time to containment |
| Open the greeting as a customer | `lea` | Nothing else depended on that server | Scan every system for flaws | Time to normal work |
| Find the owner on the list | `omar` | The next question about this server has somebody to go to | Record every system and owner | Proof |
| Knock at the server | The lab itself | It answers no more | Isolate unsupported systems | Proof |

Possible outcomes of the response:

- No alert came. Look at the scanner: docker logs osa-sp-038-scanner-1
- Ask for help: this playbook doesn't fit. The scanner finds something else on this system. It may be new and in order, or somebody else's. Ask the teams before you switch it off
- Call the service owner. A step failed, so people decide what comes next
- The server has an owner, and it is off. Give teams a way to ask for a server that starts from an approved build, so that nobody needs to start one alone

## Scenario: update-breaks

Mei takes the newest update, and Ines approves it. It has the maker's signature, and it has a mistake. The rollout stops at the test systems, which go back to the version before. Mei finds the version that the flaw's record names and sends that one out, with Noor's approval.

It plays a threat of the pattern: An update causes an outage. The event is a fault.

`./lab play update-breaks` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play update-breaks event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play update-breaks --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 2 of 2 proofs held (alert 3 s, contained 6 s, normal work 40 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/update-breaks/event.json) and [`defence.json`](scenarios/update-breaks/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Fetch the newest update | `mei` | The signature is right. It says who made the update, and not whether it works | Fetch the signed update |  |
| Ask for the rollout | `mei` | The newest one sounds like the best one | Approve the rollout |  |
| Approve the rollout | `ines` | Nothing speaks against it yet | Approve the rollout | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait until the rollout stops | `mei` | The test systems aren't well with it, so nothing else gets it | Fix in stages, within hours | Time to the alert |
| Wait until the test systems are back | `mei` | The patch service gives them the version before by itself | Fix in stages, within hours | Time to containment, Does this playbook fit? |
| Find the version that mends the flaw | `mei` | The flaw's record names it, and it isn't the newest | Collect news of new flaws |  |
| Fetch that one | `mei` | Older by a day, and well | Fetch the signed update |  |
| Ask for the rollout again | `mei` | The reason names the one that failed | Approve the rollout |  |
| Approve the rollout | `noor` | Another second person, since Ines is at lunch | Approve the rollout |  |
| Wait until every system runs it | `mei` | The same three stages | Fix in stages, within hours | Time to normal work |
| See what the website runs | `mei` | The mended version | Rescan to prove the fix | Proof |
| Look back over the whole round | The lab itself | Only the test systems ever had the update with the mistake | Fix in stages, within hours | Proof |

Possible outcomes of the response:

- The rollout never stopped. Look at the last one: patches rollouts
- Ask for help: this playbook doesn't fit. The test systems didn't come back by themselves. Ask Mei to mend them first, before anybody fetches another version
- Call the service owner. A step failed, so people decide what comes next
- Every system runs the version that is well. Tell the maker what failed, and on which systems

## Test coverage

The last run was on 2027-01-01: 39 of 39 checks passed. Of the pattern's 16 steps, 7 are tested in full and 9 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Record every system and owner | in part | Discovery through a cloud provider's interface and over every address, and a parts list for each system. The lab's scanner looks at a fixed set of addresses, and one of them is on no list |
| Set the fix times | in full |  |
| Scan every system for flaws | in part | A scanner with a public list of flaws. The lab has made-up ones |
| Collect news of new flaws | in part | The real feeds, since a lab has no way out to the internet |
| Match flaws to systems | in part | Libraries inside a program, by its parts list. The lab matches whole packages |
| Rank by exposure and attack | in full |  |
| Alert the on-call team | in part | A person who answers the page on a Sunday |
| Block the attack within minutes | in full |  |
| Check for signs of compromise | in part | A copy of the memory. The lab copies the disk |
| Fetch the signed update | in full |  |
| Approve the rollout | in part | Sign-in with a passkey, which SP-010's lab builds |
| Fix in stages, within hours | in full |  |
| Rescan to prove the fix | in full |  |
| Escalate at 24, 48 and 72 hours | in part | Three days. The test sets the opening time of a finding back |
| Approve a time-limited exception | in part | The end of an exception after days. The test sets it back |
| Isolate unsupported systems | in full |  |

## Notes

- An hour of the pattern lasts ten seconds here, so a limit of four hours is over in 40 seconds, and 72 hours take twelve minutes.
- To take a fix all the way: Mei fetches 1.5.0 and asks with `patches roll 1.5.0 why`, Ines runs `patches approve last`, and `patches rollouts` shows the stage. Version 1.5.1 isn't well, so its rollout stops at the test systems.
- `bash labs/SP-038/afresh.sh` puts the lab back to its first day. The flaws, their numbers and the program that has them are made up. Alpine's own tool makes the packages, signs them and installs them.
- The label press has no agent, and the scanner leaves it alone, since a scan can stop such a machine.
