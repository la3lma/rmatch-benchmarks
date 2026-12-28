# Help us make a fair comparison

We welcome pull requests that make an engine faster, correct a measurement,
or show us a more idiomatic way to use an API. An issue with a small example
is useful too. You can work entirely from this repository and public inputs.

1. Fork the repository and start a branch from `main`. Give a new strategy a
   distinct name and keep the old path available to reproduce published results.
2. State the workload, the library and runtime versions, the matching contract
   and which operations the timer includes. Include a small correctness test.
3. Run `python3 -B tools/occasional/check.py` and the affected adapter's check.
   Include one reproducible command in your PR. If you lack a particular machine,
   say which checks you ran. Maintainers can repeat measurements on both hosts.
4. If you have timing data, summarize repeated paired runs in the PR. Include
   registration, first scan and reuse. Document regressions as well as wins.
   Please keep logs, downloaded corpora, binaries, credentials and machine-specific
   configuration out of the source tree.

For span workloads, preserve every rule ID and half-open UTF-16 span, including
overlapping starts. For record workloads, preserve distinct rule IDs per record.
A different task can still be interesting. Label it separately so readers can
tell which results are comparable.

Maintainers review changes here before pinning a revision for a new comparison.
Updating this code does not replace any published measurement.
