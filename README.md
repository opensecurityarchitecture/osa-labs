# OSA labs

Working labs for the patterns of [Open Security Architecture](https://www.opensecurityarchitecture.org). A lab builds a pattern from code on one Linux machine, then tests the pattern's steps one by one.

## Use a virtual machine

We recommend a virtual machine (VM) that you can throw away, and that's how we test every lab. `lab install` adds Docker and changes a few kernel settings, and some labs watch the kernel for attacks, so give a lab a machine of its own.

The labs hold made-up services and data, with simple keys. Everything listens on the machine itself. Keep it that way: close the VM to the internet, and keep it away from your own systems.

Our test machine is a VM with Ubuntu 24.04 on x86-64, 8 virtual CPUs and 16 GB of memory. SP-059, the largest lab so far, uses about 4 GB of that memory and asks for 30 GB of free disk, so a smaller VM may do.

## Containers first

Inside the VM everything we can put in a container runs in one. A lab starts fast, leaves little behind, and can be built again from nothing in minutes.

Each pattern gets the smallest setup that can show its steps. For some patterns that will be one Docker Compose file. SP-059 is about a container platform, so its lab builds a Kubernetes cluster, and the cluster's three machines are containers too. A part that needs a kernel or hardware of its own gets a stand-in, and `parts.json` says so.

## Try one

You need the VM above and an account on it with sudo.

```
./lab install        # about 1.8 GB, each file and image checked against its pinned checksum
./lab up SP-059
./lab guide          # the people in the lab, the ways in, and what to try first
./lab test
./lab down
```

`./lab help` lists every command.

Add `--with soc` to `lab up` for [the virtual SOC](soc/): a SIEM beside the lab, harmless attacks to run, and detection rules to write and improve. It downloads about 1.5 GB more and needs a VM with 16 GB of memory.

## What is here

- `base/` holds the cluster and the tools that every lab shares.
- `soc/` holds the virtual SOC, which plugs into a lab.
- `labs/` has a folder for each pattern, named by the pattern's number.
- `parts.json` says how a lab simulates each kind of part that the patterns share: with real software, with a stand-in, or as an exercise for people. `python3 coverage.py <path to osa-data>` counts how much of each pattern that covers.
- `results.json` in each lab is the last run: the date, the versions, and whether each step was tested in full, in part or not at all.
- `about.json` in each lab says what it builds and what it needs. The pattern's page shows it.
- `guide.json` in each lab names its people, the ways in and first things to try. `people.json` holds the cast that all labs share.
- `./lab readme` writes each lab's README from these files, so they all read alike. A check on GitHub fails when one is out of step.

[Pattern Labs](https://www.opensecurityarchitecture.org/foundations/pattern-labs/) explains how to read the results and how we make a lab.

<!-- labs -->

| Lab | Pattern | Steps tested | Last run |
| --- | --- | --- | --- |
| [SP-059](labs/SP-059/) | [Container Platform](https://www.opensecurityarchitecture.org/patterns/sp-059/) | 11 of 15 in full | 2026-12-28 |

<!-- end -->

## How the tests work

Before we publish a result we build the lab on the VM, run every check, destroy the lab, build it again from the code and run every check again. We publish a run when all its checks pass.

- Each test carries the name of the pattern's step it tries.
- A test that expects a refusal has a control: the same probe where it should work.
- A probe counts only an answer from the far end.
- A step that the lab can show only in part says what is still to test.

## Licence

The code is under Apache 2.0. The patterns are under CC BY-SA 4.0.
