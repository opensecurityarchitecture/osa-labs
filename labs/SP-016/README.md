<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-016 DMZ Module

A DMZ between two firewalls, each with its own part of one approved set of rules. In it stand a reverse proxy with OWASP's Core Rule Set, two mail relays, a web proxy, a DNSSEC resolver and a name server for the public names. Behind it are an application and a mail server, and outside it is a small internet of the lab's own.

It builds [SP-016 DMZ Module](https://www.opensecurityarchitecture.org/patterns/sp-016/) with nftables, ModSecurity, OWASP Core Rule Set, nginx, Postfix, Squid, Unbound, Fluent Bit, SPIRE and Gitea.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 4 GB of memory and 7 GB of free disk. The first run downloads about 650 MB. In our last run the VM used 1.6 GB at rest and at most 2.2 GB during the checks. Beside labs that are already up, this one adds 0.3 GB.

```
./lab install SP-016
./lab up SP-016
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Requires

`./lab up SP-016` starts SP-017, SP-057 and SP-058 first. `./lab test` runs the checks of all these labs, and `./lab test SP-016` runs this lab's checks only.

| Lab | Interface | Purpose |
| --- | --- | --- |
| [SP-017 Network Zones and Segmentation](../SP-017/) | `policy.osa.test:8443`, image `osa-zones:lab` | The register of rules, with its two people, decides for both firewalls. The policy manager signs one set, and each firewall loads its part |
| [SP-057 Workload Identity and Secrets](../SP-057/) | SPIFFE identities for `outer-firewall` | The lab's certificate authority, and SPIRE for the program on the outer firewall |
| [SP-058 Software Supply Chain](../SP-058/) | `code.osa.test:8443` | The rules are files on the code server |

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Lea Byers | Customer | `./lab as lea` | Use the company's public services from outside: send a question with a file, and write an email |
| Ana Cody | Developer | `./lab as ana` | Use an office computer: open an approved site through the web proxy |
| Noor Finch | Security Architect | `./lab as noor` | Propose a service for the DMZ, and read the register of published services |
| Nils Wall | Network Administrator | `./lab as nils` | Approve a published service, and reload the approved firewall rules |
| Omar Vigil | Security Operations | `./lab as omar` | Read the alerts and the DMZ's logs, and isolate a server on both firewalls |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The public site | `https://front.osa.test:8443` | The reverse proxy, with OWASP's Core Rule Set. The application behind it takes requests from this proxy alone |
| Register of published services | `https://code.osa.test:8443/network/rules` | Every service that the outside can reach, with its owner and its end date. SP-017's policy manager signs one set of rules, and each firewall loads its part |
| Outbound proxy | `https://web-proxy.osa.test:3129` | The web proxy, for office computers with a device certificate. A server uses port 3128, where the proxy opens the TLS |
| DMZ logs | `~/.osa-labs/evidence/sp-016/records/records.jsonl` | What every server of the DMZ sent out. The alerts are in the folder beside it |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as lea dmz ask 'Do you open on Sunday?'; ./lab as lea dmz ask 'A file for you' --virus` | 200 for the question, and 403 for the EICAR test file. The application's log has the first one alone |
| `./lab as lea dmz mail ana@osa.test 'Good morning'; ./lab as lea dmz mail nobody@osa.test 'Good morning'` | The relay takes the first message. It turns the second away at the door, because it knows who works here |
| `./lab as nils dmz published` | Four rules, each with an owner, a reason and an end date |
| `./lab as ana dmz open https://supplier.test/; ./lab as ana dmz open https://supplier.test/ --direct` | The page comes through the proxy. The direct way ends at the inner firewall |
| `./lab as ana dmz open https://unlisted.test/` | The proxy says no, and writes it down |
| `./lab as ana dmz open https://broken.test/; sleep 5; ./lab as omar dmz alerts` | No page: the resolver checks the signature on the name (DNSSEC), and Omar has an alert |
| `./lab as omar dmz isolate mail-in an exercise; ./lab as omar dmz release mail-in` | Both firewalls answer within a second. Open sessions end, and the other servers keep running |
| `./lab reach` | An unknown machine stands in each zone, the one between the firewalls included, and tries every port |
| `./lab rebuild SP-016` | The application refuses the old certificate from that moment |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Fluent Bit](https://github.com/fluent/fluent-bit) | Ships logs | Apache-2.0 |
| [Gitea](https://github.com/go-gitea/gitea) | Code server with reviews, protected branches, build jobs and packages | MIT |
| [ModSecurity with the OWASP Core Rule Set](https://github.com/coreruleset/modsecurity-crs-docker) | Web application firewall | Apache-2.0 |
| nftables | Firewall between the network zones | part of Linux |
| [nginx](https://github.com/nginx/nginx) | Web server, reverse proxy and API gateway | BSD-2-Clause |
| [Postfix](https://github.com/vdukhovni/postfix) | Mail relay | IPL-1.0 or EPL-2.0 |
| [SPIRE](https://github.com/spiffe/spire) | Gives each program an identity, as a short-lived SPIFFE certificate | Apache-2.0 |
| [Squid](https://github.com/squid-cache/squid) | Outbound proxy with a list of allowed sites | GPL-2.0 |
| [Unbound](https://github.com/NLnetLabs/unbound) | DNS resolver | BSD-3-Clause |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| `policy.osa.test` | `outer-firewall.osa.test` | 8445 | The policy manager sends the approved rules to the second firewall as well |
| Security | `outer-firewall.osa.test` | 8445 | Security operations cuts a server off on both firewalls |
| `outer-firewall.osa.test` | `flow-records.osa.test` | 8443 | The outer firewall sends its records |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `203.0.113.70` | `internet.osa.test` | What stands in for the internet: three sites, a mail server and a name server |
| `10.77.10.70` | `front.osa.test` | The reverse proxy, with OWASP's Core Rule Set (nginx and ModSecurity) |
| `10.77.10.71` | `mail-in.osa.test` | Takes mail from outside (Postfix) |
| `10.77.10.72` | `web-proxy.osa.test` | The way out for web traffic (Squid) |
| `10.77.10.73` | `resolver.osa.test` | Looks up names outside, and checks their signatures (Unbound) |
| `10.77.10.74` | `mail-out.osa.test` | Sends mail outside (Postfix) |
| `10.77.10.75` | `name-server.osa.test` | Answers the world about our public names (Unbound) |
| `10.77.120.1` | `outer-firewall.osa.test` | The same program on the outer firewall, which stands between the outside and the DMZ |
| `10.77.20.130` | `enquiries.osa.test` | The application behind the reverse proxy |
| `10.77.20.131` | `mailbox.osa.test` | Everybody's mail (Postfix) |
| `10.77.60.90` | `dmz-logs.osa.test` | Takes the records of the DMZ's servers (Fluent Bit) |

## Scenario: resolver-stops

The server with the DMZ's resolver goes down after a bad update. Office computers find no new outside name, and the resolver sends no records. The web proxy still remembers a few names, so nobody complains yet. Omar hears that a server of the DMZ fell silent, and looks whether it tried anything before. The way around the proxy stays closed. The resolver starts again, and Ana opens an approved site.

It plays a threat of the pattern: Records are erased on a compromised server. The event is a fault.

`./lab play resolver-stops` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play resolver-stops event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play resolver-stops --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 2 of 2 proofs held (alert 23 s, contained 25 s, normal work 29 s) | 1 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/resolver-stops/event.json) and [`defence.json`](scenarios/resolver-stops/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The resolver goes down | The lab itself | The other servers of the DMZ run on |  | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | Each server of the DMZ reports every few seconds. Twenty seconds without a record raise the alert | Send logs out of the DMZ, Investigate unusual activity | Time to the alert |
| Look whether the server tried something | `omar` | A server that somebody took over tries connections that no rule names. Here there are none, so this looks like a fault | Investigate unusual activity | Does this playbook fit? |
| Try to go around the proxy | `ana` | It stays closed while the usual way is broken. Nobody opens a shortcut to help | Block other outbound traffic | Time to containment |
| Start the resolver again | The lab itself | The platform team's work, which the lab does for them |  |  |
| Wait until the server reports again | `omar` | The watch says so by itself | Send logs out of the DMZ |  |
| Open an approved site | `ana` | The proxy finds the name again | Connect to the approved site | Time to normal work |
| Try a site that isn't approved | `ana` | The list still holds | Allow approved destinations only | Proof |
| Read the alerts of the whole round | `omar` | The resolver fell silent and reports again. A page that opens proves less, since the proxy remembers names for a while | Investigate unusual activity | Proof |

Possible outcomes of the response:

- No alert came. Look at the watch: is it running, and does it know this server?
- Ask for help: this playbook doesn't fit. The server tried connections that no rule names, so somebody may have taken it over. Leave it as it is, and ask for the response to a break-in
- Call the owner of the DMZ. A step failed, so people decide what comes next
- Office computers find outside names again. Ask why the update could stop the only resolver, and whether a second one is worth its cost

## Test coverage

The last run was on 2027-01-01: 54 of 54 checks passed. Of the pattern's 16 steps, 8 are tested in full and 8 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Register each published service | in part | The data and the review date. The register has the owner, both ends, the port and the end date |
| Deny all traffic by default | in full |  |
| Admit published services only | in full |  |
| Check each request | in part | A scanner. The lab's rule looks for the EICAR text alone |
| Open one internal connection | in full |  |
| Identify the calling server | in full |  |
| Request an external site | in full |  |
| Allow approved destinations only | in part | A scanner for the downloads that the proxy opens |
| Block other outbound traffic | in full |  |
| Connect to the approved site | in full |  |
| Single access route | in part | The gateway itself, which SP-037's lab builds |
| Harden and patch each server | in part | A CIS Benchmark, and an urgent patch in a rehearsal |
| Send logs out of the DMZ | in part | Syslog. The lab sends the same records with Fluent Bit's own protocol over TLS |
| Investigate unusual activity | in part | A case with a named analyst, which SP-031's lab has |
| Isolate the compromised server | in part | A copy of the memory and the disk |
| Rebuild from a clean image | in full |  |

## Notes

- The internet here is one container of the lab. It has a supplier's site, one that nobody approved, one with an expired certificate, a mail server and a name server. Nothing in this lab calls the real internet.
- The image's own audit log keeps the headers and bodies of refused requests, so passwords and card numbers can land in it. This lab leaves both out. The log also quotes the text that a rule matched, so the shipper beside the proxy blanks it. `labs/SP-016/servers/shipper.yaml` has the few lines that do it.
- One rule finds the EICAR text in uploads and mail. In production a scanner does that work.
- With this lab up, the lab network has two firewalls for every lab. `./lab down` brings the single one back.
