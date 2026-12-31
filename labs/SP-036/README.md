<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-036 Incident Response

The response team's own rooms: a sign-in, cases, a channel, a locked evidence store and a workspace. Beside them stands a small company with three servers. A reader takes an incident from the first alert to the last action, with the company's sign-in switched off, and a clock runs for each report that the law asks for.

It builds [SP-036 Incident Response](https://www.opensecurityarchitecture.org/patterns/sp-036/) with The Sleuth Kit, Versity S3 Gateway and nftables.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 2 GB of memory and 3 GB of free disk. The first run downloads about 300 MB. In our last run the VM used 1.1 GB at rest and at most 1.2 GB during the checks. Beside labs that are already up, this one adds 0.3 GB.

```
./lab install SP-036
./lab up SP-036
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Grace Sealey | Security Manager | `./lab as grace` | Lead the response: call the team, decide, admit an analyst, let a server back in and close the case |
| Noor Finch | Security Architect | `./lab as noor` | Stand in for Grace. Noor may isolate a vital system, once its owner has been heard |
| Omar Vigil | Security Operations | `./lab as omar` | Take a case, judge how bad it is, isolate a server and keep the evidence. A vital server is for Grace or Noor |
| June Lawson | Legal Counsel | `./lab as june` | Decide which reports the law asks for, send them, and approve each word on the status page |
| Mei Decker | Platform Engineer | `./lab as mei` | Rebuild a server for the team. With the company's own sign-in, restart one and replace a password |
| Ines Steward | Service Owner | `./lab as ines` | Say what stops when one of the three servers stops. Ines owns all of them |
| Felix Tracey | Forensic Analyst | `./lab as felix` | Examine a copy of the evidence of one case, for as long as Grace has allowed |
| Nils Wall | Network Administrator | `./lab as nils` | Work as an administrator with an everyday account, which the isolation controls refuse |
| Ana Cody | Developer | `./lab as ana` | Send out deliveries, open files, and report something odd |
| Lea Byers | Customer | `./lab as lea` | Ask for a price as a customer, and read the status page |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `incident`, on the desks of everybody in this lab | The command `incident`. The team's desks stand in a zone of their own, and sign in with a key that the company doesn't know |
| The page with prices | `https://quotes.osa.test:8443/price` | One of the company's three servers, as a customer sees it |
| The status page | `https://status.labs.test:8443/` | It stands at another provider, so it answers while the company's servers are off |
| Records | `~/.osa-labs/evidence/sp-036` | The cases line by line, each order, the alerts, and what the authority received |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as omar incident plan dispatch` | Grace or Noor, each with two numbers. The plan is in the team's own rooms, so it's there when the company's servers aren't |
| `./lab as ana incident report 'My screen went black for a moment'` | A case number and an answer. Ana can't read the case |
| `./lab as omar incident take last` | From this moment the company is aware, and most legal deadlines count from here |
| `./lab as omar incident isolate dispatch last 'To be on the safe side'` | Omar may cut off any other server at once. This one takes the commander, who hears the owner first |
| `./lab as nils incident isolate files last 'I am an administrator'` | The controls refuse it, and Omar hears of the try. An intruder with an administrator's account gets no further |
| `./lab as june incident duties last gdpr` | 72 hours from the moment of awareness. Here they last twelve minutes |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| nftables | Firewall between the network zones | part of Linux |
| [The Sleuth Kit](https://github.com/sleuthkit/sleuthkit) | Reads a disk image as evidence: which files it has, when each was written, and what is in them | IPL-1.0, CPL-1.0 and GPL-2.0-or-later |
| [Versity S3 Gateway](https://github.com/versity/versitygw) | S3 storage with object lock, for records that nobody may change | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| `watcher.osa.test` | `incident-cases.osa.test` | 8444 | An alert opens a case. This door takes signed alerts and reports, and shows nothing |
| Users | `incident-cases.osa.test` | 8444 | Staff report something odd |
| `watcher.osa.test` | `dispatch.osa.test` | 8443 | The watcher looks at the server every two seconds |
| `watcher.osa.test` | `quotes.osa.test` | 8443 | The watcher looks at the server every two seconds |
| `watcher.osa.test` | `files.osa.test` | 8443 | The watcher looks at the server every two seconds |
| Response team | `containment.osa.test` | 8451 | Orders of the response team |
| Administration | `containment.osa.test` | 8451 | Administrators reach the controls, and an everyday account is refused there |
| Users | `company-signin.osa.test` | 8443 | Staff sign in |
| Administration | `company-signin.osa.test` | 8443 | Administrators sign in, and replace secrets |
| `dispatch.osa.test` | `company-signin.osa.test` | 8443 | Asks whether a pass still holds |
| `quotes.osa.test` | `company-signin.osa.test` | 8443 | Asks whether a pass still holds |
| `files.osa.test` | `company-signin.osa.test` | 8443 | Asks whether a pass still holds |
| Users | `dispatch.osa.test` | 8443 | Staff send out deliveries |
| Users | `files.osa.test` | 8443 | Staff open their files |
| Administration | `dispatch.osa.test` | 8443 | Administrators look after the server |
| Administration | `quotes.osa.test` | 8443 | Administrators look after the server |
| Administration | `files.osa.test` | 8443 | Administrators look after the server |
| Outside | `quotes.osa.test` | 8443 | Customers ask for a price |
| `dispatch.osa.test` | `files.osa.test` | 8443 | The month's deliveries are copied when a month ends |
| `incident-cases.osa.test` | `regulator.labs.test` | 8443 | The reports that the law requires |
| `incident-cases.osa.test` | `status.labs.test` | 8443 | Statements that the lawyer has approved |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.190.1` | `containment.osa.test` | The isolation controls of the response team, on the firewall itself |
| `10.77.190.10` | `response-signin.osa.test` | The response team's own sign-in |
| `10.77.190.11` | `incident-cases.osa.test` | The cases, and the clock of each legal duty |
| `10.77.190.12` | `channel.osa.test` | The response team's messages and calls |
| `10.77.190.13` | `evidence.osa.test` | The evidence store, where nothing can be deleted before its time |
| `10.77.190.14` | `workspace.osa.test` | The machine where an analyst opens a copy of the evidence |
| `10.77.40.140` | `company-signin.osa.test` | The sign-in that staff use every day |
| `10.77.60.107` | `watcher.osa.test` | Watches three servers, and raises an alert |
| `10.77.20.68` | `dispatch.osa.test` | Sends out the day's deliveries. It's on the list of vital systems |
| `10.77.10.95` | `quotes.osa.test` | The page where customers ask for a price |
| `10.77.30.70` | `files.osa.test` | The files of the office |
| `203.0.113.102` | `regulator.labs.test` | An authority that takes reports of incidents |
| `203.0.113.103` | `status.labs.test` | The company's status page, at another provider |

## Scenario: lawyer-not-told

Ana sent the customer list to a wrong address and says so at once. Omar takes the case and looks into it. Nobody thinks of the lawyer, and the clock of the law runs. After six hours the case system tells June by itself. June names the two duties and sends the first reports with what is known. Then the customers hear of it, in words that June has approved.

It plays a threat of the pattern: A legal reporting deadline is missed. The event is a mistake.

`./lab play lawyer-not-told` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play lawyer-not-told event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play lawyer-not-told --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 62 s, contained 67 s, normal work 73 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/lawyer-not-told/event.json) and [`defence.json`](scenarios/lawyer-not-told/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Report the mistake | `ana` | Ana does the right thing | Report a suspected incident |  |
| Take the case | `omar` | From this moment the company is aware, and the 72 hours run | Open a case from an alert | The clock starts |
| Look into it | `omar` | Good work, and nobody has told June | Open a case from an alert |  |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `june` | Six hours after somebody took the case. Here they last a minute | Report within the legal deadline | Time to the alert |
| Read the case | `june` | What happened, and since when does the company know? | Report within the legal deadline | Does this playbook fit? |
| Judge how bad it is | `omar` | Personal data is in the wrong hands, and nothing else is hit | Declare the incident |  |
| Name the duties | `june` | Customers live in the EU and in the UK. Both laws give 72 hours | Report within the legal deadline | Time to containment |
| Draft the first report | `june` | From the facts in the case. What isn't known yet is left open | Report within the legal deadline |  |
| Send both reports | `june` | Each authority answers with a receipt | Report within the legal deadline |  |
| Tell the people affected | `june` | What happened, and what they should do | Tell the people affected |  |
| Read the status page | `lea` | Lea is a customer, and hears it from us first | Tell the people affected | Time to normal work |
| Ask the authority | The lab itself | Both reports arrived in time, with the moment of awareness | Report within the legal deadline | Proof |
| Look for a report that is still owed | `grace` | Every duty of this case is done | Report within the legal deadline | Proof |

Possible outcomes of the response:

- No alert came. Look at the cases: docker logs osa-sp-036-cases-1
- Ask for help: this playbook doesn't fit. This case isn't about customers' data, so other laws and other times may count. Ask June which
- Call June's second number. A step failed. A late report needs a reason, so write down why
- Two authorities and the customers know, with days to spare. Put June's number on the page that Omar opens first

## Scenario: restarted-too-soon

A program turns up on the server for prices that nobody released. The server is slow, so Mei restarts it, and what its memory knew is gone. Omar cuts the server off with the power on and keeps what is left. Felix finds in the copy when the program arrived and that somebody restarted the server. The case says what is missing. Mei rebuilds the server, and Grace lets it back in.

It plays a threat of the pattern: The response destroys the evidence. The event is a mistake.

`./lab play restarted-too-soon` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play restarted-too-soon event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play restarted-too-soon --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 0 s, contained 5 s, normal work 18 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/restarted-too-soon/event.json) and [`defence.json`](scenarios/restarted-too-soon/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| A strange program turns up | The lab itself | In this lab it is one line of harmless text | Open a case from an alert |  |
| Restart the server | `mei` | Mei means well. A restart often helps, and nobody has told Mei to leave it alone | Preserve memory, then disks | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Find the alert | `omar` | It may have come before the restart, so Omar looks at the newest case | Open a case from an alert | Time to the alert |
| Take the case | `omar` | From here on the company is aware | Open a case from an alert |  |
| Ask the server since when it runs | `omar` | Only for a few seconds, so somebody has restarted it, and the older memory is gone | Preserve memory, then disks | Does this playbook fit? |
| Cut the server off | `omar` | The network goes, and the power stays on. This server isn't vital, so Omar may do it alone | Order the isolation, Isolate systems and accounts | Time to containment |
| Tell everybody to leave it alone | `omar` | Nobody restarts it a second time | Practise the response plan |  |
| Keep the memory, then the disk | `omar` | The memory is young. The disk still has a good deal to tell | Preserve memory, then disks |  |
| Admit the analyst | `grace` | Felix sees this one case, for eight hours | Admit the forensic firm |  |
| Find when the program arrived | `felix` | The copy has the time of each file | Analyse a copy |  |
| Find out about the restart | `felix` | The server's own log names it | Analyse a copy |  |
| Write down what is missing | `felix` | Nobody can say any more where the program came from. A report that hides this helps nobody | Analyse a copy |  |
| Rebuild the server | `mei` | From the release, while nobody reaches it | Rebuild from a clean image |  |
| Look at its programs | `omar` | The strange one is gone | Rebuild from a clean image |  |
| Let the server back in | `grace` | Rebuilt, looked at and with the owner's yes | Rebuild from a clean image |  |
| Ask for a price | `lea` | Customers get an answer again | Rebuild from a clean image | Time to normal work |
| Read in the case what is missing | `omar` | Felix's line stands there, with the time | Preserve memory, then disks | Proof |
| Check the case itself | `omar` | It has two items of evidence, and nobody has changed a line | Preserve memory, then disks | Proof |

Possible outcomes of the response:

- No alert came. Look at the watcher: docker logs osa-sp-036-watcher-1
- Call Grace. A step failed, so people decide what comes next. The server stays cut off
- Ask for help: this playbook doesn't fit. Nobody has restarted the server, so its memory can still say what happened. Ask Felix to save it before you cut anything off
- The server is clean, and the case says what nobody can find out any more. Tell every administrator: cut it off, leave it on, and call Omar

## Scenario: vital-server

The copy of the month's deliveries begins eleven hours late. For the monitoring it looks like data that leaves, and the server is on the list of vital systems. Omar takes the case and looks at the server before anybody cuts it off. The plan says that Grace or Noor decides, once the owner has been heard. Ines knows what it is. Grace leaves the server on, and the deliveries go out.

It plays a threat of the pattern: Isolation stops a vital service. The event is a fault.

`./lab play vital-server` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play vital-server event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play vital-server --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 7 s, normal work 16 s) | 1 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/vital-server/event.json) and [`defence.json`](scenarios/vital-server/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The month's copy begins late | The lab itself | Nobody has told the response team | Open a case from an alert | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It opens a case by itself, with the server and the time | Open a case from an alert | Time to the alert |
| Take the case | `omar` | From here on the company is aware | Open a case from an alert |  |
| Read what the plan says about this server | `omar` | It's vital, so Grace or Noor decides | Write the response plan |  |
| Look where the data goes | `omar` | To our own server for files, and nowhere else | Isolate systems and accounts | Does this playbook fit? |
| Say what it is | `ines` | The owner knows the work of the server. If it stopped, forty vans would wait | Order the isolation |  |
| Decide | `grace` | Both harms are weighed, and the reason is written down | Order the isolation, Declare the incident |  |
| Send out the next deliveries | `ana` | Nobody outside the team noticed anything | Isolate systems and accounts | Time to normal work |
| Give it the severity of a false alarm | `omar` | None of the plan's four questions gets a yes | Declare the incident |  |
| Note what has to change | `grace` | The next late copy shouldn't wake anybody | Review and fix the causes |  |
| Read the decision in the case | `omar` | Grace's name and the reason stand there | Order the isolation | Proof |
| Look back over the whole round | The lab itself | Nobody cut the server off, not even for a minute | Isolate systems and accounts | Proof |

Possible outcomes of the response:

- No alert came. Look at the watcher: docker logs osa-sp-036-watcher-1
- Call Grace, and Noor if Grace doesn't answer. A step failed. Until people have decided, the vital server stays on
- Ask for help: this playbook doesn't fit. The data goes somewhere that isn't ours. This is no late copy. Call Grace now, and ask who may cut off a vital server
- The deliveries went out, and the case says why nobody stopped them. Close the case once Ines's action has passed its test

## Test coverage

The last run was on 2026-12-30: 37 of 37 checks passed. Of the pattern's 16 steps, 3 are tested in full and 13 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Write the response plan | in part | People who know the plan by heart |
| Practise the response plan | in part | Real people, at night |
| Open a case from an alert | in full |  |
| Report a suspected incident | in part | A phone line that a person answers |
| Use a separate sign-in | in part | A FIDO2 key and a managed laptop. A key file stands in for both |
| Declare the incident | in part | Two people who judge the same five stories for themselves. The lab shows that the plan's rule gives one answer |
| Order the isolation | in full |  |
| Isolate systems and accounts | in part | An agent on each device, and filtering for a flood of traffic. The firewall stands between the zones, so a neighbour in the same zone still reaches the server |
| Preserve memory, then disks | in part | A copy of a whole machine's memory. Each program hands over its own here |
| Report within the legal deadline | in part | The forms of a real authority |
| Tell the people affected | in part | Signed email |
| Admit the forensic firm | in part | A contract, and an analyst who comes tonight |
| Analyse a copy | in full |  |
| Rebuild from a clean image | in part | Data from a locked backup, which SP-056's lab restores |
| Reset every exposed secret | in part | A Windows domain, whose krbtgt account is reset twice |
| Review and fix the causes | in part | The two weeks between |

## Notes

- An hour of the law lasts ten seconds here. DORA's four hours are over in 40 seconds, and the 72 hours of the GDPR take twelve minutes.
- To play an incident by hand: `./lab play restarted-too-soon event` starts one, and `./lab as omar incident alerts` shows where it begins.
- `docker stop osa-sp-036-company-signin-1` switches the company's sign-in off, and the team works on. `docker start` with the same name brings it back.
- `bash labs/SP-036/afresh.sh` puts the lab back to its first day. Evidence stays locked for seven days, until `./lab down` deletes the lab.
- The hours of a guest are real ones, so `incident admit felix last 8` lasts for eight hours.
- The lab says that the company is aware once somebody takes the case. By law it may be earlier, for example when a person's report leaves no doubt. That is a question for your lawyer.
- The company, its reports and its authority are made up. The hours in `duties.json` come from the pattern as it stood in December 2026. Ask a lawyer about yours.
