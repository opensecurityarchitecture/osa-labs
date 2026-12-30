<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-056 Backup and Recovery Vault

A backup of a company's directory, applications, code and keys, a vault that production can't reach, and a clean room with empty servers. Two keepers open the vault, a pipeline rebuilds sign-in and then each application, and a gate lets them back one at a time.

It builds [SP-056 Backup and Recovery Vault](https://www.opensecurityarchitecture.org/patterns/sp-056/) with restic, ClamAV, OpenBao, Versity S3 Gateway, Keycloak, PostgreSQL and nftables.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 6 GB of memory and 8 GB of free disk. The first run downloads about 900 MB.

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
| Mei | Platform Engineer | `./lab as mei` | Run a backup, read its catalogue, and build each service in the clean room. She holds no part of the vault's key |
| Nia | Key Custodian | `./lab as nia` | Give one part of the vault's key, choose the time to go back to, and send the copies to the clean room |
| Sol | Key Custodian | `./lab as sol` | Give another part of the vault's key. A third part lies in a safe |
| Paul | Manager | `./lab as paul` | Say that the data of the leave and expenses systems is right, and release each service as its owner |
| Grace | Security Manager | `./lab as grace` | Release each service as the incident's commander |
| Omar | Security Operations | `./lab as omar` | Get the alerts on a phone that needs no company sign-in, and read the record of each restore |
| Ana | Developer | `./lab as ana` | Open the leave system in the clean room to test it, and use it from the office once it's released |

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

## Network connections

The lab uses the zones of [the lab network](../../README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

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

## Test coverage

The last run was on 2026-12-30: 52 of 52 checks passed.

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
