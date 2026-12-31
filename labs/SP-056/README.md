<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-056 Backup and Recovery Vault

A backup of a company's directory, applications, code and keys, a vault that production can't reach, and a clean room with empty servers. Two keepers open the vault, a pipeline rebuilds sign-in and then each application, and a gate lets them back one at a time.

It builds [SP-056 Backup and Recovery Vault](https://www.opensecurityarchitecture.org/patterns/sp-056/) with restic, ClamAV, OpenBao, Versity S3 Gateway, Keycloak, PostgreSQL and nftables.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 6 GB of memory and 8 GB of free disk. The first run downloads about 900 MB. In our last run the VM used 2.0 GB at rest and at most 2.8 GB during the checks. Beside labs that are already up, this one adds 0.2 GB.

```
./lab install SP-056
./lab up SP-056
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-056` starts SP-010 and SP-057 first. `./lab test` runs the checks of all these labs, and `./lab test SP-056` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-010 Identity Management](../SP-010/) | `login.osa.test:8443`, `login.osa.test:8444` | The company whose sign-in service, leave system and expenses system are backed up, and rebuilt in the clean room |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Mei Decker | Platform Engineer | `./lab as mei` | Run a backup, read its catalogue, and build each service in the clean room. She holds no part of the vault's key |
| Nia Locke | Key Custodian | `./lab as nia` | Give one part of the vault's key, choose the time to go back to, and send the copies to the clean room |
| Sol Keyes | Key Custodian | `./lab as sol` | Give another part of the vault's key. A third part lies in a safe |
| Paul Reeve | Manager | `./lab as paul` | Say that the data of the leave and expenses systems is right, and release each service as its owner |
| Grace Sealey | Security Manager | `./lab as grace` | Release each service as the incident's commander |
| Omar Vigil | Security Operations | `./lab as omar` | Get the alerts on a phone that needs no company sign-in, and read the record of each restore |
| Ana Cody | Developer | `./lab as ana` | Open the leave system in the clean room to test it, and use it from the office once it's released |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The backup | `https://backup-server.osa.test:8443` | The backup server reads the directory, the applications, their code, keys and settings, and keeps them in a restic repository. `vault catalogue` shows the age of each part beside its recovery point objective |
| The vault | `vault`, on the desks of Nia and Sol | The vault fetches the backups itself and locks each file for fourteen days. No connection into it is open. `vault help` lists the commands |
| The clean room | `vault room`, on every desk of the recovery team | Empty servers, a pipeline and a gate. The pipeline checks and scans the copies, builds sign-in and the two applications, and writes down the time of every step |
| The alerts | `vault alerts`, on Omar's desk | Missed backups, changes at the source, attempts to delete a copy, and each part of the key that is given |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as mei vault backup; ./lab as mei vault catalogue` | Nine parts, each younger than its recovery point objective, and nothing in production that nobody copies |
| `./lab as nia vault pull; ./lab as nia vault points` | The times that the vault can go back to. Each is the time at which a copy arrived there |
| `./lab as nia vault open` | One of the two parts is given, and the vault stays closed |
| `./lab as sol vault open` | The vault is open. Both parts and the opening are on Omar's phone |
| `./lab as nia vault send; for _ in $(seq 60); do ./lab as mei vault room \| grep -q '"ready": true' && break; sleep 1; done; ./lab as mei vault room` | The pipeline opens the newest copy, compares every file, and scans it |
| `./lab as mei vault build sign-in` | The directory, the sign-in service and its door run in the clean room after about a minute, with new keys |
| `./lab as mei vault build leave` | The server takes its signed code and starts |
| `./lab as omar vault alerts` | Every part given, the opening, and whatever else happened to the copies |
| `./lab as sol vault close; ./lab as mei vault clear` | The vault is closed, and the clean room is empty again |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [ClamAV](https://github.com/Cisco-Talos/clamav) | Malware scan of the copies before a service is rebuilt from them | GPL-2.0 |
| [Keycloak](https://github.com/keycloak/keycloak) | Sign-in service: OpenID Connect, passkeys and account provisioning | Apache-2.0 |
| nftables | Firewall between the network zones | part of Linux |
| [OpenBao](https://github.com/openbao/openbao) | Key service: secrets, signing keys, database accounts and SSH certificates | MPL-2.0 |
| [PostgreSQL](https://github.com/postgres/postgres) | Database | PostgreSQL |
| [restic](https://github.com/restic/restic) | Encrypted backups, with every file named after the sum of its content | BSD-2-Clause |
| [Versity S3 Gateway](https://github.com/versity/versitygw) | S3 storage with object lock, for records that nobody may change | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| `backup-server.osa.test` | `backup-agent.osa.test` | 8443 | The backup server reads the directory |
| `backup-server.osa.test` | `app-agent.osa.test` | 8443 | The backup server reads the applications' data, code and settings |
| Administration | `backup-server.osa.test` | 8443 | Platform engineers run a backup and read its catalogue |
| `backup-vault.osa.test` | `backup-server.osa.test` | 8443 | The vault fetches the new files, and closes the connection. No row leads into the vault |
| `backup-vault.osa.test` | `rebuild.osa.test` | 8443 | The vault sends the clean room the copies up to a chosen time |
| `rebuild.osa.test` | `clean-gate.osa.test` | 8447 | The pipeline tells the gate which service was released |
| Users | `clean-login.osa.test` | 8443 | People sign in at the rebuilt sign-in service |
| Users | `clean-leave.osa.test` | 8443 | People use the rebuilt leave system |
| Users | `clean-expenses.osa.test` | 8443 | People use the rebuilt expenses system |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.40.130` | `backup-agent.osa.test` | SP-056: reads the directory's database for the backup |
| `10.77.20.170` | `app-agent.osa.test` | SP-056: reads the applications' data, code and settings for the backup |
| `10.77.160.10` | `backup-server.osa.test` | The backup server of production, with its repository |
| `10.77.90.50` | `backup-vault.osa.test` | The vault's own program: it fetches the backups, and sends them to the clean room |
| `10.77.90.51` | `vault-store.osa.test` | Versity S3 Gateway: the vault's copies, which nobody can delete before their time |
| `10.77.90.52` | `vault-keys.osa.test` | OpenBao: the vault's own key service, which two keepers open |
| `10.77.170.1` | `clean-gate.osa.test` | The gate of the clean room, which sits on the firewall |
| `10.77.170.10` | `clean-db.osa.test` | The clean room: the directory's database, rebuilt |
| `10.77.170.20` | `clean-sign-in.osa.test` | The clean room: Keycloak, rebuilt |
| `10.77.170.21` | `clean-login.osa.test` | The clean room: the door of the sign-in service, rebuilt |
| `10.77.170.30` | `clean-leave.osa.test` | The clean room: the leave system, rebuilt |
| `10.77.170.31` | `clean-expenses.osa.test` | The clean room: the expenses system, rebuilt |
| `10.77.170.40` | `rebuild.osa.test` | The clean room: the pipeline that rebuilds each service |

## Scenario: copies-deleted

Every backup copy on the backup server is deleted. Whoever did that could go for production next. The vault notices and keeps its own copies. Two keepers open it, and the newest copy goes to the clean room, where every file is checked. Mei rebuilds the company's sign-in from it, which shows that the copy works. Then a new backup is made.

It plays a threat of the pattern: Attacker destroys the backups, then encrypts production. The event is a misuse.

`./lab play copies-deleted` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play copies-deleted event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play copies-deleted --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2026-12-31 | 2 of 2 proofs held (alert 21 s, contained 30 s, normal work 58 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/copies-deleted/event.json) and [`defence.json`](scenarios/copies-deleted/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The copies on the backup server are deleted | The lab itself | The lab moves them aside, and brings them back after the round | Back up data and settings | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It comes to a phone that needs no company sign-in | Report changes to the copies | Time to the alert |
| See which copies the vault has | `nia` | It keeps what it has, whatever happens at the source | Lock the copy for a set time | Does this playbook fit? |
| Give one part of the key | `nia` | One part opens nothing | Open the vault with two people |  |
| Give the second part | `sol` | Now the vault is open | Open the vault with two people |  |
| Send the newest copy to the clean room | `nia` | Nothing in the clean room can reach production | Restore a clean copy |  |
| Wait until every file is checked | `mei` | Each one has the sum that was written down when it was copied, and the scan is clean | Restore a clean copy, Scan, patch and test | Time to containment |
| Rebuild the company's sign-in | `mei` | From the copy alone, with new keys | Rebuild company sign-in first |  |
| Make a new backup | `mei` | The backup server has a copy again | Back up data and settings |  |
| Fetch it into the vault | `nia` | The usual way works again | Copy the backup to the vault | Time to normal work |
| Close the vault | `sol` | The next opening takes two people again | Open the vault with two people |  |
| See that sign-in runs in the clean room | `mei` | Built from a copy that somebody tried to destroy | Rebuild company sign-in first | Proof |
| Try the rebuilt sign-in | The lab itself | It answers in the clean room, with a certificate of its own | Test that a copy restores | Proof |

Possible outcomes of the response:

- No alert came. Look at the vault's rounds, and at the way to Omar's phone
- Ask for help: this playbook doesn't fit. The vault has no copies either. Ask the incident's commander for people who can save what production still has, before anything else
- Call the incident's commander. A step failed, so people decide what comes next
- The company could have been rebuilt from the vault. Find out whose account deleted the copies, and what else it can reach

## Test coverage

The last run was on 2026-12-30: 52 of 52 checks passed. Of the pattern's 12 steps, 7 are tested in full and 5 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Back up data and settings | in full |  |
| Copy the backup to the vault | in full |  |
| Lock the copy for a set time | in full |  |
| Report changes to the copies | in full |  |
| Test that a copy restores | in part | The weekly sample by the clock. The lab restores when somebody asks |
| Open the vault with two people | in part | Hardware keys. The lab keeps each keeper's part in a file |
| Rebuild company sign-in first | in full |  |
| Build the servers from code | in part | An engineer who didn't write the code |
| Restore a clean copy | in full |  |
| Scan, patch and test | in part | Patches. The lab scans the copies and compares the code |
| Reconnect services one by one | in full |  |
| Rehearse the full recovery | in part | A yearly calendar, and a deputy who leads |

## Notes

- The vault's lock is the store's own compliance mode. It holds against every account of the store, the first one included. Whoever has root on the store's machine can still destroy the disk, so keep a second copy in another place.
- The time that counts is the one at which a copy arrived in the vault. Whoever holds the backup server can write any time into a snapshot: `restic backup --time` takes it as an option.
- The backup server's key opens the copies too, and production has it. An attacker who took it can read old copies, so the data in them needs the same care as the data itself.
- Everything that opened something before is replaced in the clean room: signing keys, application keys, administrators' passkeys and all sessions. Other people keep their passkeys, since the directory holds only the public half.
- Accounts without an HR record are closed during the rebuild. This finds an account that an attacker added long before the attack, which an earlier copy would bring back.
- The HR system and the program that makes accounts aren't rebuilt here. Bring them back last: after a restore that program makes accounts again and sends codes to people's phones.
- The rebuilt servers share one zone, so the gate controls what enters and leaves the clean room, and not what the servers there say to each other.
- The image of each server comes from the machine that the lab runs on. In real life, keep the images in the vault as well.
