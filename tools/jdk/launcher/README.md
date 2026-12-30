# Java standard library and rmatch RC2

Run in a fresh working directory on each machine. Use the same core.jar, fixtures/, runner/CompareRegex.java, classes/, verify.py and launcher/ on both. The launcher never connects to another machine. It opens a private directory per study, clears Java option overrides, and gives each JVM a separate temporary directory.

## Stage once

Use Java 21 on Apple to compile once, then transfer the identical class files with the other inputs to Linux. Neither launcher invocation requires javac. The required JDK home variables are JAVA21 and JAVA27. The exact runtimes are 21.0.13.1+2-LTS and 27.0.1.1+4.

    umask 077
    mkdir classes
    "$JAVA21/bin/javac" --release 21 -proc:none -encoding UTF-8 \
        -cp core.jar -d classes runner/CompareRegex.java

On each host run the following with host set to apple or linux. Use a new output path on each host. The host label is the only argument that should differ.

    python3 -B verify.py --classes classes
    out=results/jdkregex
    bash launcher/run.sh prepare "$out" --host "$host" --seed 4601 --timeout 150 --budget 1800
    bash launcher/run.sh check "$out"

prepare verifies the Maven Central 3.0.0-RC2 JAR, fixture manifest and files including Java-specific patterns. It records hashes of source, runner classes, launchers, HotSpot libraries, and the ordered process plan. The cross-host contract excludes host-specific values. check runs each engine in its own JVM on both JDKs and verifies canonical answer bytes. The indexOf dictionary generator includes overlapping starts. For the Gitleaks row-presence cases JDK 21 produces the binary answer file. The independent fixture digests and counts constrain both generators, and every timed scan is checked byte-for-byte.

## Exchange evidence before measuring

Copy only parity.json from the other machine to peer-parity.json in this stage. Require a matching contract and both host receipts. A mismatch blocks measurement. A timeout during full Gitleaks parity excludes only that corpus on both hosts. The smaller sample is always separate. It is deliberately enriched by taking each 32nd row from index zero and adding every hit row, retaining 7,506 of 239,738 records including all 14 hits. Never extrapolate its timing to the complete corpus. The other three targets must pass on both machines.

    bash launcher/run.sh time "$out" --peer peer-parity.json

The comparison used a 45 s parity check limit, 150 s per timed JVM and a total of 1,800 s per host including parity, excluding transfer and waiting. Pass both flags above. The shorter defaults can cut a full-corpus run short. See checks.csv and parity.json for the correctness evidence. The planning estimate charges the cold scan cost for every repetition. Changing an input, runtime or process limit requires a fresh plan and fresh checks on both hosts.

time handles Wuthering 1k, Wuthering 10k, the hit-enriched sample and then the full Gitleaks corpus in that order. Each target and JDK gets four pairs of fresh JVMs with two AB and two BA orders. A is java.util.regex and B is pure Java rmatch RC2. Each JVM prepares once, performs the first scan, then uses 200 ms warmup with at least one scan and 400 ms measurement with at least three scans. The budgets sum scan durations only. Each phase has a 100,000-scan cap. A timeout finishes the other member of the pair where the budget permits and cancels remaining pairs in that cell. An error or wrong answer stops further work. Preserve the incomplete directory and use a separate directory for any replication.

## Reading the results

time runs reduction automatically. The command below can also read an interrupted series without starting any JVM.

    bash launcher/run.sh reduce "$out"

* plan.json, parity.json, peer.json and timing.json establish order, host identity, budgets and eligibility. complete.json records complete, partial or failed status after a normal launcher return. Check this file even when the command exits successfully.
* parity/ and raw/ preserve commands, UTC timestamps, PID, exit status, JSONL events and stderr. Each process emits a begin event before expensive work. Interrupted scans have no verified completion and cannot count as wins.
* process.csv retains partial evidence. pairs.csv compares only two completed, validated processes. summary.csv groups by host, case, JDK and phase. No ratio is reported for an incomplete cell. Time columns use nanoseconds. setup_ns includes pattern preparation and retained state. first_ns is the first scan alone. one_ns adds preparation and first scan, excluding process launch and input loading. warm_ns and measure_ns summarize warmup and measured scans separately.
* Engine times are medians of process medians. jdk_over_rmatch is the median paired ratio. A value above one favors rmatch. jdk_first and rmatch_first are order splits. The range of four pairs is descriptive only. lo95 and hi95 are intentionally blank when too few pairs give a finite 95% sign interval. The individual scans in a single process are dependent.
