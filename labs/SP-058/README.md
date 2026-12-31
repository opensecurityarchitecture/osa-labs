<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-058 Software Supply Chain

A way in for software from outside, a build service that makes each release on a clean machine, a signer that stands apart from the builds, and a till that checks a release before it runs it.

It builds [SP-058 Software Supply Chain](https://www.opensecurityarchitecture.org/patterns/sp-058/) with Gitea, OpenBao, SPIRE, cosign, Trivy and nginx.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 6 GB of free disk. The first run downloads about 550 MB. In our last run the VM used 1.3 GB at rest and at most 1.7 GB during the checks. Beside labs that are already up, this one adds 0.2 GB.

```
./lab install SP-058
./lab up SP-058
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-058` starts SP-057 first. `./lab test` runs the checks of both labs, and `./lab test SP-058` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-057 Workload Identity and Secrets](../SP-057/) | `keys.osa.test:8200`, image `osa-service:lab`, SPIFFE identities for `intake`, `release-signer`, `till` | OpenBao's transit engine signs each release with a key that never leaves it. SPIRE issues the identities of the intake, the signer and the till |

## Required by

These labs require this one, and `./lab up` starts it for them:

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-008 Public Web Server](../SP-008/) | `code.osa.test:8444`, image `osa-supply:lab` | The code server, the clean build machine and the signer make each release of the website, and the deployer checks the signature before it goes live |
| [SP-016 DMZ Module](../SP-016/) | `code.osa.test:8443` | The rules are files on the code server |
| [SP-017 Network Zones and Segmentation](../SP-017/) | `code.osa.test:8443` | The code server keeps the network's rules: a rule goes live from the main branch, after a check and a second person's approval |
| [SP-028 Secure DevOps Pipeline](../SP-028/) | `code.osa.test:8444`, image `osa-supply:lab` | Its Gitea holds the code of the pipeline and runs the jobs. Its signer signs the releases, and its package registry holds them |
| [SP-029 Zero Trust Architecture](../SP-029/) | `code.osa.test:8443`, `code.osa.test:8444` | The code server holds the access policy, a second person approves each change, and its build machine tries every refusal |
| [SP-030 API Security](../SP-030/) | `code.osa.test:8444`, `code.osa.test:8443` | The code server holds the contract, a second person approves each change, and its build machine tries every refusal |
| [SP-031 Security Monitoring and Response](../SP-031/) | `code.osa.test:8443` | The code server keeps the detection rules: a rule goes live from the main branch, after a test and a second person's approval |
| [SP-032 Modern Authentication](../SP-032/) | `code.osa.test:8443` | The code server holds the approved settings of the sign-in service, and a second person approves each change there |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Ana Cody | Developer | `./lab as ana` | Request packages from outside, propose a change, and ask the till to run a release |
| Ravi Fyles | Developer | `./lab as ravi` | Request packages from outside, propose a change, review Ana's changes, and approve the releases |
| Noor Finch | Security Architect | `./lab as noor` | Change the rules for software from outside, with Omar's review |
| Omar Vigil | Security Operations | `./lab as omar` | Check advisories against every release, and block a component |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `https://code.osa.test:8443` | The command `release` asks for packages, proposes and reviews changes, approves releases and runs them |
| Package intake log | `~/.osa-labs/evidence/sp-058/intake.jsonl` | Each package that somebody asked for, the answer and the reason |
| Signing log | `~/.osa-labs/evidence/sp-058/signer.jsonl` | Each release it signed, with the commit and the checksum |
| Release verification log | `~/.osa-labs/evidence/sp-058/till.jsonl` | Each release somebody wanted to run, and why it did or didn't |
| Code server access log | `~/.osa-labs/evidence/sp-058/door/door.jsonl` | Each call, with who made it. A list of every install of a package comes from here |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as ana release fetch greeting 1.4.0` | It passes, and our own registry has a copy |
| `./lab as ana release fetch greeting 1.5.0` | A refusal. The rules ask for seven days |
| `./lab as ana release fetch price-rules 9.9` | A refusal, before anything is downloaded |
| `./lab as ana release update till-printer 2.4` | A refusal |
| `./lab as ana release propose 'Greet the customer' greeting==1.4.0` | A change with the package's version and checksum. Ana can't let it in alone |
| `./lab as ravi release review last` | The change is in, and a clean machine starts to build it |
| `./lab as ana release wait` | About 20 seconds later the release has its provenance and its parts list, both signed |
| `./lab as ana release approve last && ./lab as ana release run last` | A refusal. Ana wrote the change |
| `./lab as ravi release approve last && ./lab as ana release run last` | The till checks the signature, the builder and the source, and then runs it |
| `./lab as omar release contains greeting` | Every release that has it, from the signed parts lists |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Cosign](https://github.com/sigstore/cosign) | Signs releases and checks the signatures | Apache-2.0 |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |
| [Trivy](https://github.com/aquasecurity/trivy) | Scans images and packages for known vulnerabilities | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Users | `code.osa.test` | 8443 | Developers propose and review changes, and approve releases |
| Users | `intake.osa.test` | 8443 | Developers ask for a package from outside |
| Users | `till.osa.test` | 8443 | Developers ask the till to run a release |
| Security | `code.osa.test` | 8443 | Security operations search the parts lists and block a component |
| Security | `intake.osa.test` | 8443 | Security operations read the advisories that came in |
| `intake.osa.test` | `public.osa.test` | 8443 | The intake fetches from the public index and from suppliers. Nothing else goes outside |
| `intake.osa.test` | `code.osa.test` | 8443 | The intake reads the rules, and stores what it approved |
| Build machines | `code.osa.test` | 8444 | A build fetches its source and its components, and hands in what it made |
| `till.osa.test` | `code.osa.test` | 8443 | The till fetches a release with its signature and its approval |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `203.0.113.30` | `public.osa.test` | A package registry on the internet, with good and bad packages (nginx) |
| `10.77.10.20` | `intake.osa.test` | The way in for packages: checksum, scan and approval |
| `10.77.40.40` | `code.osa.test` | Gitea: repositories, runners, and the package registry for releases |
| `10.77.20.30` | `till.osa.test` | The till, which verifies a release before it runs it |

## Scenario: component-flaw

An advisory names a component that the till's program uses. Attackers use the flaw already, and the mended version came out this morning. Omar finds every release that has the component, and blocks it. Noor asks for an exception, because the mended version is younger than the rules allow, and Omar agrees. Ana and Ravi bring out a new release.

It plays a threat of the pattern: A new flaw can't be located. The event is a fault.

`./lab play component-flaw` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play component-flaw event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play component-flaw --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 1 s, contained 4 s, normal work 21 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/component-flaw/event.json) and [`defence.json`](scenarios/component-flaw/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The advisory is published | The lab itself | The outside feed names greeting 1.4.0. Everything about the flaw is made up |  | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Hold the advisories against every release | `omar` | Omar looks for himself here, so the time to the alert is the time of this command. The signed parts lists say which releases have the flaw, so nobody has to ask the developers | Match new flaws to releases | Time to the alert |
| See what the till runs | `ana` | Old releases have it too. This is the one that customers meet | Match new flaws to releases | Does this playbook fit? |
| Block the component | `omar` | From here no build can take it, and the list of every install says who has it | Block the component | Time to containment |
| Ask for an exception for the mended version | `noor` | It came out this morning, and the rules ask for seven days. The exception is for this one version, with its reason | Set rules for outside software |  |
| Agree to the exception | `omar` | The architect can't put a rule into force alone | Set rules for outside software |  |
| Fetch the mended version | `ana` | Every other rule still holds for it: its checksum, its licence and the scan | Fetch a package |  |
| Propose the change | `ana` | The lock file names the new version with its checksum | Submit code for review |  |
| Review the change | `ravi` | Somebody who didn't write it | Submit code for review |  |
| Wait for the build and the signature | `ana` | On a clean machine, as for every release | Build on a clean machine, Sign the release |  |
| Approve the release | `ravi` | The urgent way has the same two people as the usual one | Approve the release |  |
| Run the new release | `ana` | The till checks the signature, the builder, the source and the approval, and then runs it | Verify, then run the release | Time to normal work |
| See what the till runs now | `ana` | The parts list of the running release has the mended version | Match new flaws to releases | Proof |
| Ask for the flawed version again | `ana` | The block holds, so it can't come back with another change | Block the component | Proof |

Possible outcomes of the response:

- No release was found. Check that each release has a signed parts list, and that the feed is read
- Ask for help: this playbook doesn't fit. The release that customers use doesn't have this component. There is no hurry, so ask the release's owner to plan it
- Call the service owner. A step failed, so people decide what comes next
- The till runs the mended version. Let the exception end once the version is seven days old, and look at the other programs on the list

## Test coverage

The last run was on 2026-12-30: 33 of 33 checks passed. Of the pattern's 13 steps, 8 are tested in full and 4 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Set rules for outside software | in full |  |
| Fetch a package | in part | A real malware scanner. This one knows a single harmless test line |
| Check a supplier's update | in part | A rollout in stages |
| Submit code for review | in part | Signed commits |
| Install approved packages | in full |  |
| Build on a clean machine | in full |  |
| Sign the release | in full |  |
| Approve the release | in full |  |
| Verify, then run the release | in full |  |
| Match new flaws to releases | in part | Today's real advisories. The lab reads a made-up one |
| Report unusual behaviour | not tested | A sensor on the running system. SP-059's lab has one |
| Block the component | in full |  |
| Rebuild on clean machines | in full |  |
