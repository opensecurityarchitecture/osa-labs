# The virtual SOC

The tools of a security operations team, in containers beside a lab. Run an attack, read the records it leaves, write a detection rule, and test the rule against the attack and against ordinary activity.

```
./lab up SP-059 --with soc     # the lab, with the virtual SOC beside it
./lab soc                      # load the rules again after you change one
./lab detect                   # run the lab's attacks and measure the time to detection
./lab detect --quiet 600       # ten minutes of ordinary activity, with no findings expected
```

The console is at `https://localhost:8443` on the VM, user `admin`. The first start prints where the password is. To open the console from your own machine, use an SSH tunnel: `ssh -L 8443:localhost:8443 <your VM>`. The first start downloads about 1.5 GB.

## Components

| Component | Function | Memory |
|---|---|---|
| [Wazuh](https://wazuh.com) 5.0.0 database | Keeps the records and runs the rules once a minute | 3.3 GB |
| Wazuh manager | Reads each record and sorts its fields | 0.5 GB |
| Wazuh console | Shows records and findings | 0.2 GB |
| Collector | Sends the lab's files to the manager | 0.03 GB |

`SOC_HEAP=1g` before `lab up` makes the database smaller. Together with SP-059's lab it all uses about 8 GB, so 16 GB is comfortable.

SP-059's lab sends two kinds of record: Falco's events, which say what programs do inside the containers, and the cluster's audit log, which says who asked for what.

## Write a detection

A detection is a folder in the lab's `detections/`:

- `rule.yml` is the rule, in [Sigma](https://sigmahq.io), a common format that converts to most SIEMs. It uses the field names of the Kubernetes audit log and of Falco.
- `attack.sh` is a harmless attack that the rule should find. It works only on the lab's own services, and cleans up after itself.

`community.txt` names rules from [SigmaHQ](https://github.com/SigmaHQ/sigma) that load beside the lab's own. Each is fetched at a fixed version and checked against its checksum. They carry their authors' names and the Detection Rule License.

`./lab soc` loads your changes. Wazuh takes about two minutes to make new rules active. `decoders/` says which fields of each record Wazuh keeps, and `load.py` translates the names in a rule.

## Notes

- Records arrive in batches about 20 seconds apart, and the rules run once a minute. Expect a finding within two minutes.
- `kubectl exec` is recorded with the verb "get" since Kubernetes 1.30, and with "create" before that. A rule that names one verb finds only one of the two.
- A rule needs both tests. `lab detect` shows that it finds the attack, and `lab detect --quiet` that ordinary work doesn't set it off. Try both after each change.
- Make the last quiet test longer than an hour: `lab detect --quiet 5400`. A cluster renews its tokens about once an hour, and that set off one of the community rules after two shorter tests had passed.
- Falco sees each event on all three machines of the cluster, because they share one kernel.
- Wazuh's own feed of known flaws is switched off, to save memory.
