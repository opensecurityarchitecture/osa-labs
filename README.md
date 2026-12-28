# OSA labs

Working labs for the patterns of [Open Security Architecture](https://www.opensecurityarchitecture.org). A lab builds a pattern from code on one Linux machine, then tests the pattern's steps one by one.

**Use a machine that you can throw away.** The labs hold made-up services and data, with simple keys. Everything listens on the machine itself. Keep it that way.

## Try one

You need Ubuntu 24.04 on an x86-64 machine, an account with sudo, about 16 GB of memory and 30 GB of free disk. That's the size we tested on; a smaller machine may do.

```
./lab install        # about 1.8 GB, each file and image checked against its pinned checksum
./lab up SP-059
./lab test
./lab down
```

`./lab` by itself lists every command.

## What is here

- `base/` holds the cluster and the tools that every lab shares.
- `labs/` has a folder for each pattern, named by the pattern's number.
- `parts.json` says how a lab simulates each kind of part that the patterns share: with real software, with a stand-in, or as an exercise for people. `python3 coverage.py <path to osa-data>` counts how much of each pattern that covers.
- `results.json` in each lab is the last run: the date, the versions, and whether each step was tested in full, in part or not at all.
- `about.json` in each lab says what it builds and what it needs. The pattern's page shows it.

[Pattern Labs](https://www.opensecurityarchitecture.org/foundations/pattern-labs/) explains how to read the results and how we make a lab.

| Lab | Pattern |
|---|---|
| [SP-059](labs/SP-059/) | [Container Platform](https://www.opensecurityarchitecture.org/patterns/sp-059/) |

## How the tests work

- Each test carries the name of the pattern's step it tries.
- A test that expects a refusal has a control: the same probe where it should work.
- A probe counts only an answer from the far end.

## Licence

The code is under Apache 2.0. The patterns are under CC BY-SA 4.0.
