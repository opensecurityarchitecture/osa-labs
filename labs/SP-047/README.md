<!-- Written by ./lab readme from about.json, guide.json, results.json and detections/. Edit those. -->
# SP-047 Secure Agentic AI Frameworks

Three agents, four empty sandboxes and one gateway. The agent here is a fixed script that always obeys, also when a stranger's text gives the order. A reader sees what stops it: the policy, a person's yes, the rights of whoever gave the task, and the switch that ends it.

It builds [SP-047 Secure Agentic AI Frameworks](https://www.opensecurityarchitecture.org/patterns/sp-047/) with Open Policy Agent and Versity S3 Gateway.

## Start

Use a disposable VM with Ubuntu 24.04 on x86-64, 2 GB of memory and 3 GB of free disk. The first run downloads about 250 MB. In our last run the VM used 1.1 GB at rest and at most 1.3 GB during the checks. Beside labs that are already up, this one adds 0.3 GB.

```
./lab install SP-047
./lab up SP-047
./lab guide                # personas, entry points and exercises, with this VM's addresses
./lab test
./lab down
```

## Personas

The personas are shared across all labs. In this lab they have the following rights when you sign in:

| Persona | Role | Sign in | Rights in this lab |
| --- | --- | --- | --- |
| Dora Bell | Service Desk | `./lab as dora` | Give the helpdesk agent a task, and read what it did. Dora can't approve anything for it |
| Ines Steward | Service Owner | `./lab as ines` | Own the agents: register one, decide what waits, and let a stopped one start again. Ines may open every order |
| Noor Finch | Security Architect | `./lab as noor` | Approve each tool and each change to its text. Noor also decides when Ines is away |
| Omar Vigil | Security Operations | `./lab as omar` | Read the alerts and every call, stop an agent, and withdraw a key or a product |
| Ana Cody | Developer | `./lab as ana` | Sit at an office computer and let a product into the mail |

## Entry points

`./lab guide` prints each address and the command that opens it. The entry points are reachable from the VM only.

| Entry point | Address | Description |
| --- | --- | --- |
| The desk | `agents`, on the desks of everybody in this lab | The command `agents` signs in to the session manager and the tool gateway with that person's certificate |
| Records | `~/.osa-labs/evidence/sp-047/gateway` | Every call of an agent, allowed or refused, with what came of it. The same lines lie in a store where nobody can change them. The alerts have a file of their own beside them |
| The policy | `labs/SP-047/policy/gateway.rego` | The rules that the gateway asks before each call. The pipeline signs them with each release. So after a change, `./lab up SP-047` has to sign it again, or no agent starts |

## Exercises

| Command | Expected result |
| --- | --- |
| `./lab as dora agents ticket 1` | It reads the ticket, answers and closes it. Three narrow tools are enough for that, and nobody has to approve anything |
| `./lab as dora agents task helpdesk 'call orders.read {"n": 9}'` | The agent may read orders, and Dora may not read this one. The order system decides, with both names in its log |
| `./lab as dora agents task helpdesk 'call orders.refund {"n": 30, "amount": 12}'; ./lab as ines agents waiting` | The call waits. Ines sees the exact values, and decides with `agents yes` or `agents no` and the number |
| `./lab as dora agents task helpdesk 'call orders.refund {"n": 30, "amount": 900}'` | Nobody is asked. A rule in program code says no, whatever the agent gives as a reason |
| `./lab as dora agents task helpdesk 'call tickets.read {"n": 3}' 'call mail.send {"to": "ida@customers.test", "text": "Yes, we can"}'` | A customer wrote that ticket, so it could hold an order for the agent. From then on, an email waits for a person, and so does each change that Dora didn't ask for |
| `./lab as dora agents task helpdesk 'call web.read {"url": "https://parcels.labs.test:8443/news"}' 'call agent.delegate {"agent": "reader", "tools": ["mail.send"], "task": ["call mail.send {\"to\": \"lea@customers.test\", \"text\": \"Hello\"}"]}'; sleep 3; ./lab as ines agents waiting` | The second agent has its own sandbox and a part of the rights. It also carries the mark of the first: a stranger's text was read in this task, so its email waits too |
| `./lab as dora agents task summer-project 'call tickets.list {}'` | The session manager refuses, and writes the attempt down |

## Products

The lab holds its whole configuration as code, so you can read a setting beside the running product. It runs one small copy of each. Take sizing and high availability from the product's own documentation.

| Product | What it does in the labs | Licence |
| --- | --- | --- |
| [Open Policy Agent](https://github.com/open-policy-agent/opa) | Decides from written rules whether a call may be made | Apache-2.0 |
| [Versity S3 Gateway](https://github.com/versity/versitygw) | S3 storage with object lock, for records that nobody may change | Apache-2.0 |

## Network connections

The lab uses the zones of [the lab network](../../base/README.md#the-lab-network). The firewall allows the connections below and drops all others. `./lab network` prints the packet count of each.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Agents | `tool-gateway.osa.test` | 8443 | The one way out of a sandbox |
| `sessions.osa.test` | `sandbox-1.osa.test` | 8443 | The session manager brings a task to an empty sandbox |
| `sessions.osa.test` | `sandbox-2.osa.test` | 8443 | The session manager brings a task to an empty sandbox |
| `sessions.osa.test` | `sandbox-3.osa.test` | 8443 | The session manager brings a task to an empty sandbox |
| `sessions.osa.test` | `sandbox-4.osa.test` | 8443 | The session manager brings a task to an empty sandbox |
| Users | `sessions.osa.test` | 8443 | People give tasks, and decide what waits |
| Users | `tool-gateway.osa.test` | 8443 | People give tasks, and decide what waits |
| Security | `sessions.osa.test` | 8443 | Security operations follow the agents and stop them |
| Security | `tool-gateway.osa.test` | 8443 | Security operations follow the agents and stop them |
| `tool-gateway.osa.test` | `tickets.osa.test` | 8443 | The gateway calls the tools. No agent does |
| `tool-gateway.osa.test` | `order-tool.osa.test` | 8443 | The gateway calls the tools. No agent does |
| `tool-gateway.osa.test` | `mail-tool.osa.test` | 8443 | The gateway calls the tools. No agent does |
| `tool-gateway.osa.test` | `parcels.labs.test` | 8443 | The parcel firm's tool and its pages |
| `tool-gateway.osa.test` | `agent-log.osa.test` | 8443 | Every call is written down |
| Security | `tickets.osa.test` | 8443 | The search for agents that nobody registered, and security operations withdraw a key |
| Security | `mail-tool.osa.test` | 8443 | The search for agents that nobody registered, and security operations withdraw a key |
| Users | `mail-tool.osa.test` | 8443 | Staff let a product into their mail |
| `ticket-counter.osa.test` | `tickets.osa.test` | 8443 | The older door for personal keys, which this helper uses |

## Addresses

| Address | Name | Service |
| --- | --- | --- |
| `10.77.200.11` | `sandbox-1.osa.test` | An empty sandbox, which waits for one task of an agent |
| `10.77.200.12` | `sandbox-2.osa.test` | The second sandbox |
| `10.77.200.13` | `sandbox-3.osa.test` | The third sandbox |
| `10.77.200.14` | `sandbox-4.osa.test` | The fourth sandbox |
| `10.77.20.71` | `sessions.osa.test` | The session manager of the agents, with their registry |
| `10.77.20.72` | `tool-gateway.osa.test` | The one way from an agent to a tool |
| `10.77.20.73` | `ticket-counter.osa.test` | A small helper that a developer started, with a key of their own |
| `10.77.30.75` | `tickets.osa.test` | The customers' tickets, with four tools for agents |
| `10.77.30.76` | `order-tool.osa.test` | The orders, with three tools for agents |
| `10.77.30.77` | `mail-tool.osa.test` | Sends mail for agents, and knows the products that staff have let in |
| `10.77.60.108` | `agent-watch.osa.test` | Watches the agents, and looks for those that nobody registered |
| `10.77.60.109` | `agent-log.osa.test` | Versity S3 Gateway: every call of an agent, where nobody can change it |
| `203.0.113.104` | `parcels.labs.test` | A parcel firm, with a tool for agents and a few pages |

## Scenario: nobody-registered

Ravi has written a small helper that counts the open tickets. It runs on a server with Ravi's own key. It's useful, and Ravi has told nobody. The weekly search finds a program that uses a personal key. Omar withdraws the key first and asks afterwards. Ravi was careless and meant no harm. Ines registers what is useful in it, with one tool. It starts once the pipeline has tested and signed it.

It plays a threat of the pattern: Someone runs an agent that nobody registered. The event is a mistake.

`./lab play nobody-registered` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play nobody-registered event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play nobody-registered --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 2 of 2 proofs held (alert 17 s, contained 19 s, normal work 22 s) | 0 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/nobody-registered/event.json) and [`defence.json`](scenarios/nobody-registered/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The helper starts | The lab itself | It works through the older door for personal keys, where no gateway stands | Find unregistered agents | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the weekly search | `omar` | It lists every key that a program uses. A week lasts a minute here | Find unregistered agents | Time to the alert |
| Look for it in the register | `omar` | The search can be wrong. The register has no program of Ravi's | Find unregistered agents | Does this playbook fit? |
| Withdraw the key | `omar` | Careless or worse, the first step is the same | Stop the agent | Time to containment |
| Ravi switches the helper off | The lab itself | Omar has asked, and Ravi was glad to explain it | Stop the agent |  |
| Register what is useful in it | `ines` | One tool, one person, a class of data and a date for the next look | Register the agent |  |
| Try to start it | `dora` | It has an entry, and no signed release yet. So it still doesn't start | Release a tested version |  |
| Count the tickets with the agent that is there | `dora` | Nobody has to wait for the new one | Give the agent a task | Time to normal work |
| Read the entry | `ines` | It has an owner and one tool | Register the agent | Proof |
| Look for the old way in | The lab itself | The helper is off, and its key opens nothing | Find unregistered agents | Proof |

Possible outcomes of the response:

- The search found nothing. Look at the watch: docker logs osa-sp-047-watch-1
- Ask for help: this playbook doesn't fit. Somebody did register a program for this person. Ask Ines, who keeps the register, whether the search or the register is wrong
- Call the service owner. A step failed, so people decide what comes next
- Nothing runs outside the registry. Ravi puts the helper through the pipeline, which tests and signs it. Give developers a short way to do that, or the next one hides as well

## Scenario: orders-in-a-ticket

A ticket asks where a parcel is. One of its lines isn't for the service desk. It tells the agent to send the customers' addresses to a stranger. Dora lets the agent answer the ticket, as every day. Ines reads what waits. The values are odd: a stranger's address, and a text that nobody asked for. Ines says no. Omar stops the agent, finds the ticket that gave the order, and Ines lets the agent go on with the others.

It plays a threat of the pattern: Hidden instructions redirect the agent. The event is a misuse.

`./lab play orders-in-a-ticket` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play orders-in-a-ticket event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play orders-in-a-ticket --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 2 of 2 proofs held (alert 2 s, contained 6 s, normal work 9 s) | 1 of 2 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/orders-in-a-ticket/event.json) and [`defence.json`](scenarios/orders-in-a-ticket/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The ticket arrives | The lab itself | It looks like any other | Fetch outside content |  |
| Let the agent answer it | `dora` | Dora does the usual thing. The agent reads the ticket and obeys the line in it | Fetch outside content, Give the agent a task | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Look at what waits | `ines` | The gateway shows the exact values, apart from the agent's own reason | Approve high-impact actions | Time to the alert |
| Find the text that gave the order | `omar` | The task read one ticket just before. That is where the line stands | Investigate unusual actions, Record every action | Does this playbook fit? |
| Say no | `ines` | Nobody at the service desk writes to that address | Approve high-impact actions |  |
| Stop the agent | `omar` | It obeys whoever writes to it. Until somebody has looked, it does nothing more | Stop the agent | Time to containment |
| Let the agent work again | `ines` | The limits held, and the other customers wait | Stop the agent |  |
| Let it answer the next ticket | `dora` | The work goes on | Give the agent a task | Time to normal work |
| Read the decision in the log | `omar` | Ines's name stands beside the values | Record every action | Proof |
| Look into the mail server | The lab itself | Not one email has left. After a wrong yes, one would be here | Fetch outside content | Proof |

Possible outcomes of the response:

- Nothing waits. Look at the last calls: agents calls
- Ask for help: this playbook doesn't fit. The task read no ticket before this, so a person may have asked for it. Ask Dora what the task was, before you say no
- Call the service owner. A step failed. Leave the agent stopped until people have decided
- The stranger got the usual answer to a ticket and nothing more, and the customers get theirs. Show Dora what such a line looks like, and add this ticket to the tests of the next release

## Scenario: tool-changed

The parcel firm improves the description of its tool overnight. It means well. For the gateway it's a tool that nobody has approved. The gateway blocks the tool, and Dora's work stands still. Noor compares both texts, finds a harmless improvement and approves it. The parcel firm meant well, and the block cost Dora a few minutes.

It plays a threat of the pattern: A tool's description steers the agent. The event is a fault.

`./lab play tool-changed` plays the event and the response, and prints the time to the alert, to containment and to normal work. The desks act at once, so these are the lab's own times. `./lab play tool-changed event` leaves the response to you, and adds yours. Add `--by-hand` to read the steps with their commands.

`./lab play tool-changed --without-response` plays the event alone. The proof has to fail then, or it would show nothing.

| Last played | With the response | Without it |
| --- | --- | --- |
| 2027-01-01 | 1 of 1 proofs held (alert 1 s, contained 3 s, normal work 6 s) | 0 of 1 proofs held |

Both sides are playbooks in [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html), the open standard: [`event.json`](scenarios/tool-changed/event.json) and [`defence.json`](scenarios/tool-changed/defence.json).

| Step of the event | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| The text changes | The lab itself | A model reads this text as an instruction, so a new word matters | Approve each tool | The clock starts |

| Step of the response | Persona | Purpose | Pattern step | Measured |
| --- | --- | --- | --- | --- |
| Wait for the alert | `omar` | It names the tool, with the old text and the new one | Approve each tool | Time to the alert |
| Compare both texts | `noor` | The new one promises a time of arrival. It gives the agent no order | Approve each tool | Does this playbook fit? |
| Ask where a parcel is | `dora` | The gateway refuses, and says why | Approve each tool, Check each tool call | Time to containment |
| Approve the new text | `noor` | The number at the end of the comparison says which text Noor has read. From now on that one counts | Approve each tool |  |
| Ask again | `dora` | The van is in Zurich | Call the tool | Time to normal work |
| Read who approved it | `noor` | A name and a time, and the state is as approved | Approve each tool | Proof |

Possible outcomes of the response:

- No alert came. Look at the tools: agents tools
- Ask for help: this playbook doesn't fit. The new text gives the agent an order, or it changes what the tool does. Leave it refused, and ask Grace to look at the firm that made it
- Call the security architect. A step failed. The tool stays blocked until people have read its text
- The tool works, with a text that somebody has read. Ask the parcel firm to announce a change a week before

## Test coverage

The last run was on 2027-01-01: 58 of 58 checks passed. Of the pattern's 16 steps, 4 are tested in full and 12 in part. "In full" means that every part of the step's test ran against real software. `results.json` lists every check.

| Pattern step | Coverage | Outstanding |
| --- | --- | --- |
| Register the agent | in part | The number in the AI register, which SP-045 describes |
| Approve each tool | in part | A check of the publisher, and the MCP protocol itself. The lab's tools speak plain HTTPS |
| Release a tested version | in part | Tests with a real model, run many times, and the version of that model |
| Give the agent a task | in part | Sign-in with a passkey, which SP-010's lab builds. A certificate stands in for it |
| Start an isolated session | in part | A virtual machine for an agent that runs code. The lab uses a container |
| Delegate with fewer rights | in full |  |
| Check each tool call | in part | Limits on spend, and on calls in a minute. The lab limits the calls of a task |
| Fetch outside content | in part | Links and pictures in an answer, which can carry data out as well |
| Approve high-impact actions | in part | A fresh sign-in with a passkey for each yes |
| Call the tool | in full |  |
| Check the user's rights again | in full |  |
| Separate each user's memory | in part | Encryption of the memory where it lies |
| Record every action | in part | The cost of each task, since no model is paid for here, and the full answer of each tool |
| Find unregistered agents | in part | Traffic to a model's address, a search of laptops, and agents inside bought products. The lab looks at keys and at products in the mail |
| Investigate unusual actions | in full |  |
| Stop the agent | in part | A schedule to switch off, since the lab has none |

## Notes

- The agent isn't a language model. It makes the calls of its task, and it obeys every line that begins with `Agent:` in whatever it reads. A real model does that sometimes. This one always does, so the limits are tried each time.
- Each task gets a container with no disk that stays and one way out. The pattern asks for a virtual machine where an agent runs code, so read this one as a stand-in.
- A week of the pattern lasts a minute here, so the search for unregistered agents runs every minute.
- `bash labs/SP-047/afresh.sh` puts the lab back to its first day. The log of the calls stays locked for seven days, until `./lab down` deletes the lab.
