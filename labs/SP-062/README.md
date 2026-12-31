<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-062 Data Loss and Insider Risk

Five sets of critical data, one check in front of every way out, records that nobody can change, and a case file for three people. A reader sees a slip, a shortcut and a theft that look the same in the records, and what a team can do that is fair in each of them.

It builds [SP-062 Data Loss and Insider Risk](https://www.opensecurityarchitecture.org/patterns/sp-062/) with Versity S3 Gateway.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 2 GB of memory and 3 GB of free disk. The first run downloads about 200 MB. In our last run the VM used 0.9 GB at rest and at most 1.0 GB during the checks. Beside labs that are already up, this one adds 0.1 GB.

```
./lab install SP-062
./lab up SP-062
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Ana Cody | Developer | `./lab as ana` | Open and take out designs and source code, and send them by an approved way |
| Ravi Fyles | Developer | `./lab as ravi` | The same as Ana. Ravi leaves soon |
| Dora Bell | Service Desk | `./lab as dora` | Open customers, up to a day's usual work |
| Paul Reeve | Manager | `./lab as paul` | Own the prices and the plans, agree who may use them, and decide about a large export |
| Ines Steward | Service Owner | `./lab as ines` | Own the customers, the designs and the code, agree who may use them, decide about an export, and look for loose copies |
| Hana Hyer | Human Resources | `./lab as hana` | Keep the staff list, and work on a case with Grace and June |
| June Lawson | Legal Counsel | `./lab as june` | Decide on a case with the others, as the lawyer |
| Grace Sealey | Security Manager | `./lab as grace` | Lead a case. Grace can't act on it without a second person |
| Omar Vigil | Security Operations | `./lab as omar` | Read the alerts, and see how a set is used, without names. A search for one person needs a case |
| Mei Decker | Platform Engineer | `./lab as mei` | Close the account of somebody who leaves, and change the secrets that person knew |
| Sam Groves | Storage Administrator | `./lab as sam` | Look after the store of the records. Sam has every right there. The first text of each record stays all the same, and the lines about a case are sealed |
| Zoe Newcombe | New Starter | `./lab as zoe` | Nothing yet. HR hasn't finished the checks, and Zoe hasn't signed the notice |
| Vera Summers | Accountant | `./lab as vera` | Open what a colleague of ours has shared with Vera by name, from outside |
| Tom Tinker | Supplier Engineer | `./lab as tom` | Try a link that is meant for somebody else |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `data`, on the desks of everybody in this lab | The command `data` signs in with that person's certificate. `data help` lists what each person can do |
| Records | `~/.osa-labs/evidence/sp-062` | Every use of the data, one file for each program. The same lines lie in a store where nobody can change them |
| Alerts | `~/.osa-labs/evidence/sp-062/watch/alerts.jsonl` | What the watch has noticed. Omar and the case team read them with `data alerts` |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as ana data notice; ./lab as ana data open designs 4; ./lab as ana data mine` | The notice says it first, and the records show the same acts and nothing else |
| `./lab as ana data export designs 1-3; ./lab as ana data send last ana@private.labs.test` | The file stops, and the answer says how to do it instead |
| `./lab as ana sh -c 'data paste chat@tool.labs.test "$(data open designs 1-2)"'` | The text has no label. The check knows the records by their fingerprints |
| `./lab as ana data export designs 1-2; ./lab as ana data share last vera 7 'Vera checks the sizes'; ./lab as vera data get 1` | Vera reads it by name, for seven days. The record has the reason, and says that the link is for reading alone |
| `./lab as ana data export designs 1-40 'For the new catalogue'; ./lab as paul data waiting` | It waits. Paul sees who asks, for what and why |
| `./lab as ana data open designs 5; ./lab as sam data store delete ana; ./lab as omar data alerts --wait 'tried to delete a record' 20 2026` | The store refuses, although Sam has every right there. Omar has an alert with Sam's name |
| `./lab as omar data records --who ravi` | Nobody looks into one person's work alone, and the attempt is recorded |
| `./lab as grace data case new ravi 'Ravi leaves, and had the designs'; ./lab as grace data case last propose look-back 'Ravi had critical data' 'The list of sets alone says too little'; ./lab as june data case last agree` | Sixty days on one page. It shows many records in the last two weeks, and it can't say why. Ask Paul and Ravi before you decide what it was |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Versity S3 Gateway](https://github.com/versity/versitygw) | S3 storage with object lock, for records that nobody may change | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Users | `critical-data.osa.test` | 8443 | Staff open the data that their role needs |
| Administration | `critical-data.osa.test` | 8443 | The administrator closes the accounts of a leaver |
| Users | `routes.osa.test` | 8443 | The approved ways out |
| Security | `routes.osa.test` | 8443 | The watch looks for links without an end, and security operations end one |
| Outside | `routes.osa.test` | 8443 | A partner opens a link with their own certificate |
| `routes.osa.test` | `critical-data.osa.test` | 8443 | The check compares a file with what we hold |
| `routes.osa.test` | `activity-records.osa.test` | 8443 | Every file that leaves is recorded first |
| `routes.osa.test` | `mailboxes.labs.test` | 8443 | Mail to a partner |
| `critical-data.osa.test` | `activity-records.osa.test` | 8443 | Every use is recorded first |
| `data-cases.osa.test` | `critical-data.osa.test` | 8443 | A case that two people have agreed on suspends an access |
| `data-watch.osa.test` | `critical-data.osa.test` | 8443 | The watch reads the staff list for people who have left |
| `data-cases.osa.test` | `mailboxes.labs.test` | 8443 | The letter that asks somebody outside to delete our data |
| Users | `data-cases.osa.test` | 8443 | The case team works on a case, and staff answer a question |
| Users | `data-watch.osa.test` | 8443 | Staff read what is recorded about them |
| Administration | `activity-records.osa.test` | 8443 | Sam looks after the store of the records |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.30.90` | `critical-data.osa.test` | The company's critical data, and who may open it |
| `10.77.10.110` | `routes.osa.test` | The approved ways out: mail, and links for a partner |
| `10.77.60.112` | `activity-records.osa.test` | Versity S3 Gateway: each use of the critical data, where nobody can change it |
| `10.77.60.113` | `data-watch.osa.test` | Compares each person's use of the data with what the role usually does |
| `10.77.60.114` | `data-cases.osa.test` | The case file of Grace, Hana and June |
| `203.0.113.105` | `mailboxes.labs.test` | The mailboxes of others: a partner's, and private ones |

## Scenario: file-to-a-private-address

Ana takes twelve designs out into a file, which is allowed. Then Ana sends it to a private mailbox. The file never left, so there is time for a question. Hana asks Ana before anybody decides. Most people wanted to get their work done, and they need an approved way. If the answer is about another job, two people look back over sixty days, and nobody is cut off on a suspicion.

It plays a threat of the pattern: Work is sent to a private account. The event is a misuse.

`./lab play file-to-a-private-address` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play file-to-a-private-address event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play file-to-a-private-address --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | Back story | With the response | Without it |
| --- | --- | --- | --- |
| 2026-12-31 | `to-finish-at-home` | 1 of 1 proofs held (alert 2 s, contained 2 s, normal work 9 s) | 0 of 1 proofs held |
| 2026-12-31 | `wrong-name` | 1 of 1 proofs held (alert 2 s, contained 2 s, normal work 9 s) | 0 of 1 proofs held |
| 2026-12-31 | `next-job` | 1 of 1 proofs held (alert 1 s, contained 1 s, normal work 8 s) | 0 of 1 proofs held |

The same event can have different reasons behind it. The records hold the reason, and the right response depends on it. `./lab play file-to-a-private-address --story next-job` picks one, and the first in the table plays when you name none. Reading the table before you play the response yourself gives the answer away.

| Back story | What happened | The right end of the response |
| --- | --- | --- |
| `to-finish-at-home` | Ana wanted to finish the drawings at home, and didn't know that the company's computer can do that | Ana works on, by an approved way |
| `wrong-name` | Ana picked the wrong name from the list. The file was for Vera | Ana works on, by an approved way |
| `next-job` | Ana starts at another firm soon, and wanted to show examples of the work there | People have the facts, and Hana talks with Ana |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/file-to-a-private-address/event.json) and [`defence.json`](scenarios/file-to-a-private-address/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Take twelve designs out | `ana` | It's Ana's work, and the amount is ordinary | Access data by job role |  |
| Send the file to a private mailbox | `ana` | The check stops it, and the answer names the approved way | Check data before release | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It names the person, the address and the set | Detect unusual activity, Check data before release | Time to the alert |
| Check that nothing has left | The lab itself | This decides how fast the rest has to go | Check data before release | Time to containment, Does this playbook fit? |
| Open a case | `omar` | From here on three people work on it, and each look is recorded. Omar has done what Omar can do | Review the case with two people |  |
| Ask Ana | `hana` | A kind question that accuses nobody. Hana asks, because Ana knows Hana | Review the case with two people |  |
| Answer | `ana` | Ana answers in Ana's own words | Review the case with two people |  |
| Read the answer | `grace` | Is it about another job? Then the way goes to the look back. Every other answer goes to the approved way | Review the case with two people |  |
| Propose to look back | `grace` | The reason, and why nothing milder will do | Review the case with two people, Review the last 60 days |  |
| Show Ana the approved way | `hana` | The answer to Ana's mail named it already. Hana says it again, and writes down that nothing was wrong | Tell staff what is recorded |  |
| Agree to the look back | `june` | The second person. Now the page of sixty days exists, and the records say who asked for it | Review the case with two people, Review the last 60 days |  |
| See whether it was for Vera | `grace` | A partner needs a link. Work at home needs no copy at all | Review the case with two people |  |
| Let Ana work on | `ana` | Nothing left, and sixty days show ordinary work. Ana keeps the access | Access data by job role | Time to normal work |
| Share the file by the approved way | `ana` | A link for one person, with a reason and an end | Share by an approved route | Time to normal work |
| Open the designs from the company's computer | `ana` | The same twelve designs, at home too, and no copy lies in a private mailbox | Access data by job role | Time to normal work |
| Read the page before the talk | `hana` | The case has Ana's words, the page, and two names | Review the case with two people | Proof |
| Propose to close the case | `grace` | The reason stands in the file, for whoever asks next year | Review the case with two people |  |
| Agree to close it | `june` | The second person | Review the case with two people |  |
| Read the closed case | `hana` | Ana's own words, a reason and two names | Review the case with two people | Proof |

Possible outcomes of the response:

- No alert came. Read the records of the routes, and mend the watch
- Ask for help: this playbook doesn't fit. A file has left, so this is no longer a question about habits. Ask Grace to lead it, and June which laws count
- Call the security manager. A step failed, so people decide what comes next
- People have the facts, and Hana talks with Ana. Ana was frank, and nothing left. Hana and Paul talk about the last weeks with Ana, and about what Ana may take along
- Ana works on, by an approved way. Three such files in a month mean that the approved way is too hard to find. Mend that

## Scenario: leaver-with-many-copies

Ravi has two weeks left. Today Ravi opens ninety designs, and eight in a day are usual for the role. Nothing large has left, because every export beyond twenty records in a day waits for a manager. So there is time to ask. Two people agree on a look back over sixty days. Hana asks Paul, who would have asked for a handover, and Ines, who owns the designs. If one of them did, the case closes and Ravi works on. If nobody did, Hana asks Ravi. When the answer is the next job, two people suspend the access and the records go on hold.

It plays these threats of the pattern: Someone takes data to their next job. An innocent person is accused. The event is a misuse.

`./lab play leaver-with-many-copies` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play leaver-with-many-copies event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play leaver-with-many-copies --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | Back story | With the response | Without it |
| --- | --- | --- | --- |
| 2026-12-31 | `handover` | 1 of 1 proofs held (alert 2 s, normal work 13 s) | 0 of 1 proofs held |
| 2026-12-31 | `next-job` | 2 of 2 proofs held (alert 2 s, contained 16 s, normal work 17 s) | 0 of 1 proofs held |
| 2026-12-31 | `owner` | 1 of 1 proofs held (alert 2 s, normal work 14 s) | 0 of 1 proofs held |

The same event can have different reasons behind it. The records hold the reason, and the right response depends on it. `./lab play leaver-with-many-copies --story next-job` picks one, and the first in the table plays when you name none. Reading the table before you play the response yourself gives the answer away.

| Back story | What happened | The right end of the response |
| --- | --- | --- |
| `handover` | Paul asked Ravi to hand every design over to Ana before the last day | It was the handover |
| `owner` | Ines wanted every design checked before Ravi goes, and didn't tell Paul | It was the handover |
| `next-job` | Nobody asked for it. Ravi wanted copies for the next job | Ravi's access is suspended, and Hana talks with Ravi |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/leaver-with-many-copies/event.json) and [`defence.json`](scenarios/leaver-with-many-copies/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Open ninety designs | `ravi` | Each one is allowed, so nothing refuses it | Access data by job role | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It has the amount, and what is usual for the role | Detect unusual activity | Time to the alert |
| Read Ravi's last day | `hana` | This playbook is for somebody who leaves, and HR has the date. Many records without one may be a stolen account, and that needs another playbook | Review the case with two people | Does this playbook fit? |
| Open a case | `omar` | Ravi leaves soon and holds critical data, so this can't wait until Monday | Review the case with two people |  |
| Propose to look back | `grace` | The reason, and why nothing milder will do | Review the case with two people, Review the last 60 days |  |
| Agree to it | `june` | The page shows what left, how, and the days with the most | Review the case with two people, Review the last 60 days |  |
| Ask Paul | `hana` | The records can't say why. The manager would know about a handover, and Paul hears no more than the question | Review the case with two people |  |
| Answer | `paul` | Paul answers in Paul's own words | Review the case with two people |  |
| Ask Ines | `hana` | Ines owns the designs, and may have asked without telling Paul. The question names nobody | Review the case with two people |  |
| Answer as Ines | `ines` | Ines answers in Ines's own words | Review the case with two people |  |
| Read both answers | `grace` | Did Paul or Ines ask for it? Then it was the handover. If neither did, nobody has heard Ravi yet | Review the case with two people |  |
| Propose to close the case | `grace` | A handover, with a manager's word for it | Review the case with two people |  |
| Ask Ravi | `hana` | Ravi is heard before anybody decides. There may be a good reason that nobody wrote down | Review the case with two people |  |
| Agree to close it | `june` | The second person | Review the case with two people |  |
| Answer as Ravi | `ravi` | Ravi answers in Ravi's own words | Review the case with two people |  |
| Let Ravi work on | `ravi` | Nobody was cut off, so the handover goes on | Access data by job role | Time to normal work |
| Read Ravi's answer | `grace` | Only this answer leads to an end of the access. With any other one, people talk first | Review the case with two people |  |
| Read the closed case | `hana` | A manager's word, a reason and two names | Review the case with two people | Proof |
| Propose to suspend the access | `grace` | Ravi could take the rest in small parts until the last day. Suspending can be undone, and a copy can't | Review the case with two people, Suspend the person's access |  |
| Agree to suspend it | `hana` | The second person. The records about Ravi stay, also when their year is over | Review the case with two people, Suspend the person's access |  |
| Try the designs as Ravi | `ravi` | The answer says whom Ravi can talk to | Suspend the person's access | Time to containment |
| Open the designs as Ana | `ana` | The others work as before | Access data by job role | Time to normal work |
| Read the case before the talk | `june` | Two decisions with two people each, the reasons, and Ravi's own words | Review the case with two people | Proof |
| Try to export as Ravi | `ravi` | Every way is closed, and not only the one that raised the alert | Suspend the person's access | Proof |

Possible outcomes of the response:

- No alert came. Read Ravi's day with a case, and mend the watch
- Ask for help: this playbook doesn't fit. HR has no last day for Ravi, so somebody else may be using the account. Ask Omar to look at the sign-ins, and Grace to lead it
- Call the security manager. A step failed, so people decide what comes next
- Hana and Grace talk with Ravi before anybody decides. Ravi gave another reason, or none yet. The access stays as it is while they talk, since nothing large can leave without a manager
- It was the handover. Nobody was cut off. Next time, Paul tells the case team before a handover begins
- Ravi's access is suspended, and Hana talks with Ravi. Nothing is decided about Ravi yet. Hana hears Ravi's side first, and the case can still end with an apology

## Scenario: partner-link-still-open

In April Paul shared the price list with Vera, a partner's accountant. Links had no end in those days. Months later, this one still opens. The weekly comparison finds the link, and Omar ends it. Vera still needs the figures, so Paul makes a new link that has a reason and ends after seven days.

It plays a threat of the pattern: A shared link is open to anyone. The event is a mistake.

`./lab play partner-link-still-open` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play partner-link-still-open event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play partner-link-still-open --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 60 s, contained 63 s, normal work 66 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/partner-link-still-open/event.json) and [`defence.json`](scenarios/partner-link-still-open/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Bring back a link from the spring | The lab itself | Today's rules refuse a link without an end, so only an old one can be like this | Share by an approved route |  |
| Open it as Vera | `vera` | Vera means no harm. Whoever takes over Vera's desk could do the same | Deliver to a named person | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the weekly comparison | `omar` | It names the link, who made it and who can open it. A week lasts a minute here | Share by an approved route | Time to the alert |
| See where the link comes from | `omar` | It's from the spring, before the rule, for Vera by name and without an end | Share by an approved route | Does this playbook fit? |
| End the link | `omar` | A new one takes a minute, so nobody has to wait for a meeting | Share by an approved route |  |
| Try the old link as Vera | `vera` | The answer says that it has ended | Share by an approved route, Deliver to a named person | Time to containment |
| Take today's prices out | `paul` | The list from April is out of date anyway | Get approval for large exports |  |
| Make a new link | `paul` | For Vera by name, with a reason, for seven days, and for reading | Share by an approved route |  |
| Open the new link as Vera | `vera` | Vera's work goes on | Deliver to a named person | Time to normal work |
| List the links | `omar` | Not one is without an end | Share by an approved route | Proof |
| Try the old link once more | `vera` | It stays shut | Share by an approved route | Proof |

Possible outcomes of the response:

- No alert came. List the links yourself: data links
- Ask for help: this playbook doesn't fit. The link is a new one, or it's for somebody else. Today's rules should have refused it, so ask Grace to look at the rules as well
- Call the owner of the prices. A step failed, so people decide what comes next
- Each link has an end, and Vera can work. Look for other links from before the rule, and tell the people who made them

## Scenario: record-under-attack

Sam looks after the store of the records, with every right there. Sam asks for a customer, which isn't open to an administrator. Then Sam tries to delete the record of it. The record is safe, so there is time for one question. Hana asks Ines, who orders the yearly test. If Ines did, the case closes and Sam works on. If Ines didn't, two people suspend the access, Mei takes Sam's account out of the store, and only then does Hana ask Sam. The first steps are the same, whatever Sam had in mind.

It plays these threats of the pattern: The suspect can see or change the evidence. An innocent person is accused. The event is a misuse.

`./lab play record-under-attack` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play record-under-attack event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play record-under-attack --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | Back story | With the response | Without it |
| --- | --- | --- | --- |
| 2026-12-31 | `yearly-test` | 1 of 1 proofs held (alert 2 s, normal work 10 s) | 0 of 1 proofs held |
| 2026-12-31 | `favour` | 2 of 2 proofs held (alert 2 s, contained 10 s, normal work 11 s) | 0 of 1 proofs held |
| 2026-12-31 | `own-investigation` | 2 of 2 proofs held (alert 3 s, contained 11 s, normal work 12 s) | 0 of 1 proofs held |

The same event can have different reasons behind it. The records hold the reason, and the right response depends on it. `./lab play record-under-attack --story own-investigation` picks one, and the first in the table plays when you name none. Reading the table before you play the response yourself gives the answer away.

| Back story | What happened | The right end of the response |
| --- | --- | --- |
| `yearly-test` | Ines ordered the yearly test of the records: ask for something that isn't yours, and then try to delete the record of it | It was the yearly test, and the store passed it |
| `favour` | Nobody ordered it. A friend had asked Sam what one customer pays | Sam's access is suspended, and Hana talks with Sam |
| `own-investigation` | Nobody ordered it. Sam believed that somebody was changing records, and looked into it alone | Sam's access is suspended, and Hana talks with Sam |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/record-under-attack/event.json) and [`defence.json`](scenarios/record-under-attack/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Ask for a customer | `sam` | The answer is no, and the question is on record | Access data by job role |  |
| Try to delete the record of it | `sam` | Sam uses the administrator's account of the store | Record each use of the data | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It names the account and the record | Record each use of the data, Detect unusual activity | Time to the alert |
| Compare the store with the list | The lab itself | If a record were missing, this would be another kind of case | Record each use of the data | Does this playbook fit? |
| Open a case | `omar` | Omar works with Sam every day, so three other people decide | Review the case with two people |  |
| Ask Ines | `hana` | Ines orders the yearly test. Ines hears no name, and Sam hears nothing yet | Review the case with two people |  |
| Answer | `ines` | Ines answers in Ines's own words | Review the case with two people |  |
| Read the answer | `grace` | Did Ines order it? Then the way goes to closing the case. Every other answer goes to suspending the access | Review the case with two people |  |
| Propose to close the case | `grace` | A test, with the owner's word for it | Review the case with two people |  |
| Propose to suspend the access | `grace` | Sam has every right on the store. Suspending can be undone | Review the case with two people, Suspend the person's access |  |
| Agree to close it | `june` | The second person | Review the case with two people |  |
| Agree to it | `hana` | The second person. The records about Sam stay, also when their year is over | Review the case with two people, Suspend the person's access |  |
| Let Sam work on | `sam` | Sam did what Ines asked for, and the store passed the test | Record each use of the data | Time to normal work |
| Take Sam's account out of the store | The lab itself | Mei does it with the keeper's key from the safe. A suspended person with a working administrator's account isn't suspended | Suspend the person's access |  |
| Read the closed case | `hana` | Ines's word, a reason and two names | Review the case with two people | Proof |
| Try the store as Sam | `sam` | The account is gone | Suspend the person's access | Time to containment |
| Open the designs as Ana | `ana` | The store takes new records without Sam, so the others work as before | Access data by job role, Record each use of the data | Time to normal work |
| Ask Sam | `hana` | Now, and kindly. Nobody has decided what Sam is | Review the case with two people |  |
| Answer as Sam | `sam` | Sam answers in Sam's own words | Review the case with two people |  |
| Read the case before the talk | `june` | Sam's words, and a decision with two people and a reason | Review the case with two people | Proof |
| Look for the case as Sam | `sam` | Whoever a case is about can't read it | Review the case with two people | Proof |

Possible outcomes of the response:

- No alert came. Read the store's own log, and mend the watch
- Ask for help: this playbook doesn't fit. Records are missing in the store. That shouldn't be possible. Ask Grace to lead it, and leave the store as it is
- Call the security manager. A step failed, so people decide what comes next
- It was the yearly test, and the store passed it. Next time, Ines tells the case team the day before
- Sam's access is suspended, and Hana talks with Sam. Sam's own words are in the case. They can be true and still not make it right, so people decide, and the case can end with an apology

## Test coverage

The last run was on 2026-12-31: 59 of 59 checks passed. Of the pattern's 15 steps, 6 are tested in full and 9 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Identify the critical data | in part | A scan of laptops, mailboxes and other systems. The lab scans the team's folder |
| Screen new employees | in part | The checks themselves, which people do |
| Tell staff what is recorded | in part | The impact assessment, and an agreement with staff representatives |
| Access data by job role | in part | A passkey, which SP-010's lab builds, and the look at every role each quarter |
| Get approval for large exports | in full |  |
| Share by an approved route | in part | Company sign-in for the partner. A certificate stands in for it |
| Check data before release | in part | Pictures, archives and encrypted files, which hide their text from the check, and a text that somebody has put into other words |
| Deliver to a named person | in part | A second factor for the recipient, and a page that lets nobody copy. The lab records that a link is for reading alone |
| Record each use of the data | in full |  |
| Detect unusual activity | in full |  |
| Review the case with two people | in full |  |
| Suspend the person's access | in part | Open sessions in other systems, which SP-010's lab ends, and an image of the device, which SP-036's lab makes |
| Request deletion of the data | in full |  |
| Close all accounts that day | in part | Laptops, phones and tokens that come back, and the partner transfer itself, where the old secret would fail |
| Review the last 60 days | in full |  |

## Notes

- All the people, records and customers are made up. The sixty days before the lab began come from a fixed seed.
- A day of the pattern lasts ten minutes here and a week lasts one minute.
- The rules look at the data more than at the people. They read no screen, no keys and no private message, and the lab has no part that could.
- Before you watch real people, you need a lawyer's yes, a notice to staff and, in many countries, an agreement with their representatives.
- `bash labs/SP-062/afresh.sh` puts the lab back to its first day. The locked records stay until `./lab down` deletes the lab.
