# SP-059 Container Platform

The lab builds [the pattern](https://www.opensecurityarchitecture.org/patterns/sp-059/) with two made-up teams. The shop team runs a web page and an orders service. The records team runs a service with a database, on machines set aside for sensitive work. The orders service may read records, and nothing else may.

`results.json` says which steps were tested, and what the others wait for.

## Good to know

- Kubernetes adds network policies together. A deny-all policy isolates nothing while another policy allows the traffic. The test for "Isolate the compromised workload" shows it, and then shows what works: remove the labels that the allow policies match, and cut the connections already open.
- All three machines share one kernel, because they are containers. Falco therefore reports each event three times.
- Kubernetes merges repeated events and drops some of them. On a cluster that has run for a day, look for Flux's repairs in the log of its controller, as the test does.
- The key for the cluster's database is a file on the machine. A production cluster would use a key service.
