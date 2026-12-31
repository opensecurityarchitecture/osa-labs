# Contributing to the OSA labs

Thank you for helping. New detections, checks, events and playbooks are all welcome, and so are reports of what went wrong on your machine.

Please open an issue first for anything large. In a pull request, say how you tested your change. A new detection comes with its rule and a harmless attack that sets it off. A new check says what to try and the result to expect. Each event is a fixed script that stays inside the lab network and works on made-up data. Each response has one step, before it contains anything, that says whether the playbook fits. When it doesn't, the playbook asks a person for help.

## The terms

These apply to everything you send to this repository from 30 December 2026.

"OSA" here means the founders of Open Security Architecture, named on the [core team page](https://www.opensecurityarchitecture.org/about/core-team/), and any company or foundation they set up to run it.

**Your work stays yours.** You keep the copyright in what you contribute, and you may use it anywhere else as you like.

**What you allow OSA.** You give OSA a permanent, worldwide, free licence to use, change, publish and license your contribution, under the [licences of this repository](README.md#licence) and under other terms as well. We need the second part so that a company can buy OSA for a product that it doesn't share.

**What OSA promises.** Whatever we publish from your contribution stays available to everybody under an open licence too. We credit you by the name that you choose.

**What you confirm.** The work is your own, or you have the right to give it, also towards your employer. You tell us about each part that comes from somewhere else, with its licence.

**How you agree.** Add this line to each commit, with your own name and email address:

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` writes it for you. The address is public, and GitHub's private address for your account works too.

To add the line to commits you have already made, run this on your branch, where `upstream` is this repository:

```
git fetch upstream
git rebase --signoff upstream/main
git push --force-with-lease
```

A check looks for the line in each pull request from a fork. If you only correct a typo or a link, leave the line out: one of the team will merge your change as it is.
