# rmatch benchmarks

**[3.0.0-RC2 on Apple and AMD](https://la3lma.github.io/rmatch-performance-measurements/rc2.html)** ·
[The benchmark story](https://la3lma.github.io/rmatch-performance-measurements/story.html) ·
[221 Gitleaks rules](https://la3lma.github.io/rmatch-performance-measurements/rc2.html#gitleaks) ·
[RE# paper cases](https://la3lma.github.io/rmatch-performance-measurements/paper.html) ·
[All reports](https://la3lma.github.io/rmatch-performance-measurements/)

Can you make your engine faster while returning the same matches?
[Run one Java workload](#start-with-one-workload), [try RE# without Java](tools/occasional/resharp/REVIEW.md#reproduce-the-reference)
or [send a pull request](CONTRIBUTING.md). We can repeat promising changes on
both machines.

## How much does a loop over Java patterns cost?

[Run the JDK comparison](tools/jdk/README.md) with one precompiled `Pattern`
per rule and pure Java rmatch 3.0.0-RC2. Return every matching rule ID for
each line of Rust source, or every overlapping word span in *Wuthering Heights*.
Check [the setup and scan times](https://la3lma.github.io/rmatch-performance-measurements/#jdk-rc2)
before drawing conclusions about a short job.

## Try the RE# paper workloads

[Run the separate Rebar comparison](tools/paper/README.md) on the original
27 curated cases or add 14 selected extensions. It asks for non-overlapping
matches and checks every span across RE#, Rust regex and rmatch. The
[results](https://la3lma.github.io/rmatch-performance-measurements/paper.html)
stay separate from the 18 overlapping-match workloads below.

## One search or 32?

The RC2 survey asked RE# 1.0.6 on .NET 10.0.11 to search separately for
[32 spellings of SHERL](tools/occasional/resharp/cases.json#L266-L291).
In a [separate experiment](https://la3lma.github.io/rmatch-performance-measurements/resharp.html#casing),
one combined expression ran faster on scans 4–12 in all 96 pairs across
two machines and four .NET runtimes. The first scan usually took longer.

These spellings cannot overlap. Our [C# adapter](tools/occasional/resharp/driver/Program.cs#L21-L68)
looks up the rule ID for each match inside the timer. Could RE# return
the rule ID and span for each of the 102 matches more directly?
[Try both strategies](tools/occasional/resharp/REVIEW.md#compare-the-two-strategies-in-12-paired-blocks)
or [suggest an API in an issue](https://github.com/la3lma/rmatch-benchmarks/issues/new?title=RE%23%20sherlock-casing%20adapter).

## Start with one workload

On Apple Silicon, use an ARM64 shell and JDK. Check that `python3 -c 'import platform; print(platform.machine())'`
prints `arm64`. Use a native Python or `arch -arm64 python3` on a universal
installation. The native schedule checks the host architecture.

Use Python 3.11+, Git, curl and a JDK 21 or newer. Run these commands from the
repository root. The offline checks are independent of downloads and Java.

```sh
python3 -B tools/occasional/check.py
```

The [published RC2 JAR](https://central.sonatype.com/artifact/no.rmz/rmatch/3.0.0-RC2)
runs in pure Java. Start with a fresh checkout and verify the download.
The [RC2 study](https://github.com/la3lma/rmatch-benchmarks/tree/739bb347eec81ef882422410083bbdc489bb8704)
used JDK 21.0.13.1 and 27.0.1.1.

```sh
mkdir -p work results
curl -fsSL --proto '=https' https://repo.maven.apache.org/maven2/no/rmz/rmatch/3.0.0-RC2/rmatch-3.0.0-RC2.jar -o work/base.jar
python3 - <<'PY'
from hashlib import sha256
from pathlib import Path
if sha256(Path("work/base.jar").read_bytes()).hexdigest() != "eb2e44e70b2719abd9b7aeafa899e1996a81636dc03c7b49298397307c1758ec":
    raise SystemExit("Unexpected RC2 JAR")
PY
```

After verification, prepare the shared inputs and run one workload.

```sh
python3 -B tools/occasional/resharp/fixtures.py --work work/resharp --fetch
python3 -B tools/occasional/run.py --jar work/base.jar --data work/resharp/workdata \
  --select sherlock-space --forks 1 --out results/java-check
```

The shared input preparer only needs Python and public downloads. The
[manifest](tools/occasional/resharp/cases.json) pins the files and expected
match identities. It identifies the source and terms for each workload. Use
[Loghub](https://github.com/logpai/loghub) for research or academic purposes
under its terms, retain its LICENSE and cite Zhu et al., *Loghub: A Large
Collection of System Log Datasets for AI-driven Log Analytics*, ISSRE 2023.
The preparer also uses [Rebar](https://github.com/BurntSushi/rebar) and the
rmatch text corpus. It obtains these sources only on request. Keep all corpora
and generated results out of version control.

For the 18-workload Java study omit `--select` and set `--forks` to the
desired sample size. Add `--re2j work/re2j.jar` for a Java-only comparison.
This general survey is convenient for exploration. For the published block
orders use the two separate schedules below.

For [Gitleaks](gitleaks/README.md), set `RMATCH_JAR="$PWD/work/base.jar"`
and use `revision=dbce5335fcd42032236a752f569e3e33028a62b4` in the Java example.
RC2 used 16 processes per Java configuration and 18 per native engine on
both hosts. The older native examples use eight on Apple, so change
`--processes` to 18 there. The [Matomo user-agent test](#matomo-user-agents)
is a separate study.

<details>
<summary>Reproduce the earlier survey using 507dd2ff</summary>

The [earlier 18-workload survey](https://la3lma.github.io/rmatch-performance-measurements/simd.html)
used a snapshot. In a separate checkout of this repository, use these
commands in place of the RC2 download and the optional release checkout.
Then prepare the same inputs and use fresh result directories.

```sh
mkdir -p work results
git clone https://github.com/la3lma/rmatch.git work/rmatch
git -C work/rmatch checkout --detach 507dd2ff5b792e07ec142a8913e5a91f10dd74af
(cd work/rmatch && ./mvnw -q -pl rmatch -am -DskipTests package)
cp work/rmatch/rmatch/target/rmatch-3.0.0-SNAPSHOT.jar work/base.jar
```

</details>

## Managed references

The [RE# reviewer guide](tools/occasional/resharp/REVIEW.md) explains the exact
pattern handling, runtime comparison and verification. The survey reference is
**Resharp 1.0.6 on .NET 10.0.11**. SDK 10.0.400 builds the same net10.0 adapters
for each exact runtime. The public [Homebrew bottle](https://ghcr.io/v2/homebrew/core/dotnet/blobs/sha256:2d6c38d16688574920a6e658b1dbc8e16d998a66aa0c171fc55f274a8f3097ed)
contains the matching **FSharp.Core 10.1.400** package. The helper verifies the
bottle and extracts just this [MIT-licensed dependency](tools/occasional/resharp/feed/LICENSE).
It never executes the bottle. An existing exact package may be supplied with
`--package FILE` instead of `--fetch`.

```sh
python3 -B tools/occasional/resharp/fsharp.py --fetch
runner=tools/occasional/resharp/run.py
python3 -B "$runner" prepare --fetch --install-sdk --resharp 1.0.6 --runtime 10.0.11
python3 -B "$runner" run --resharp 1.0.6 --runtime 10.0.11 --casing single --out results/resharp-1.0.6-net-10.0.11
python3 -B "$runner" verify --out results/resharp-1.0.6-net-10.0.11
```

Both the RC2 and earlier surveys use `--casing single`. To run the same 18 workloads
with the combined search for sherlock-casing, use [`--casing union`](tools/occasional/resharp/REVIEW.md#use-the-union-in-the-18-workload-survey)
and a new output path.

For a three-way rotation of **RE2/J 1.8** on both JDKs and **RE# 1.0.6**
on .NET 10.0.11, first export `JAVA21` and `JAVA27` pointing to the absolute
JDK homes for 21.0.13.1 and 27.0.1.1. The runner checks the jar by SHA-256.

```sh
curl -fsSL --proto '=https' https://repo.maven.apache.org/maven2/com/google/re2j/re2j/1.8/re2j-1.8.jar -o work/re2j.jar
python3 -B tools/occasional/managed.py --work work/resharp --jar work/base.jar \
  --re2j work/re2j.jar --resharp 1.0.6 --runtime 10.0.11 --out results/managed.jsonl
```

This schedule uses 600 fresh processes on each machine. For setup checks use
`--smoke` with a different output path. These three configurations run separately
from rmatch. Compare their medians without claiming paired wins across sessions.

## Native and opt-in JNI comparisons

**The published RC2 comparisons use explicit factory choices.** The runner
[maps 16 workloads to JNI routes](https://github.com/la3lma/rmatch-benchmarks/blob/739bb347eec81ef882422410083bbdc489bb8704/tools/occasional/simd/sweep.py#L16-L25).
The [Java adapter](https://github.com/la3lma/rmatch-benchmarks/blob/739bb347eec81ef882422410083bbdc489bb8704/tools/occasional/simd/Measure.java#L38-L74)
calls the corresponding factory and supplies its input format. Both Wuthering
dictionaries use the pure Java result in both views. Neither the survey nor
the separate prepared-input study uses the experimental `AcceleratedRMatch`
selector.

For RC2, build the six optional JNI modules from the [same tagged source](https://github.com/la3lma/rmatch/tree/rmatch-3.0.0-RC2)
as the published JAR. First check out the source and verify the commit.

```sh
git clone --depth 1 --branch rmatch-3.0.0-RC2 https://github.com/la3lma/rmatch.git work/rmatch
test "$(git -C work/rmatch rev-parse HEAD)" = dbce5335fcd42032236a752f569e3e33028a62b4
```

Build [native RE2 2026-12-08](re2/README.md). Export both JDK homes as above.
For Apple Silicon set `VS` to the absolute prefix of an arm64 Vectorscan 5.4.14
build containing `include/hs` and `lib/libhs.a`. For Linux on AMD Zen 5 with
AVX-512 VBMI, set `HS_ROOT` to a new absolute build directory and
`HYPERSCAN_SOURCE` to the [Hyperscan 5.4.2](https://github.com/intel/hyperscan/releases/tag/v5.4.2)
source directory. Use GCC 15, Boost headers, CMake, Ninja and Ragel. On Linux only,
run `(cd "$HS_ROOT" && sh "$SIMD/build-hs.sh" "$HYPERSCAN_SOURCE")` after
exporting `SIMD` as below. The build checks the two CPU feature sets separately.

```sh
export SIMD="$PWD/tools/occasional/simd"
mkdir work/native
cp work/base.jar work/native/base.jar
cp -R work/rmatch/rmatch-jni work/native/jni
cp -R work/resharp/workdata work/native/workdata
cp re2/obj/runner work/native/native-re2
(cd work/native && sh "$SIMD/build.sh")
(cd work/native && python3 -B "$SIMD/paired.py" check --check --cases sherlock-space) > results/native-check.jsonl
(cd work/native && python3 -B "$SIMD/paired.py" full) > results/native.jsonl
```

The native schedule inserts one RE2 process in each rotating block of Java, JNI
and native block scanners. A JNI factory can fall back to Java on ineligible
input. The [runner checks native entry](https://github.com/la3lma/rmatch-benchmarks/blob/739bb347eec81ef882422410083bbdc489bb8704/tools/occasional/simd/sweep.py#L98-L104)
for every JNI scan, including the replay. A scan can still finish in Java.
Scans use one worker. The Java and RE2 replay checks include rule ID,
start and exclusive end in UTF-16 units. The block scanners verify rule IDs
and byte endpoints. A replay sits outside the timed loop.

## Prepared Sherlock input

The [prepared-input comparison](tools/occasional/simd/prepared.py) is separate from
the headline ranking. Use the same native stage as above. This compiles the
[second Java adapter](tools/occasional/simd/prepared/Measure.java) into its own
directory, so the ordinary adapter remains unchanged.

```sh
(
  cd work/native
  modules=base.jar
  for jar in jni/*/build/*.jar; do modules="$modules:$jar"; done
  "$JAVA21/bin/javac" -proc:none --release 21 --module-path "$modules" \
    --add-modules ALL-MODULE-PATH -d prepared "$SIMD/prepared/Measure.java"
)
(cd work/native && python3 -B "$SIMD/prepared.py" bounded) > results/prepared-short.jsonl
(cd work/native && python3 -B "$SIMD/prepared.py" long12k) > results/prepared-long.jsonl
```

The short schedule runs 40 blocks of 36 scans on each JNI path and 12 on
native RE2. Compare scans 4–12. The long schedule runs 12 blocks of 12,000
scans per process on all paths. The long job includes both setup and scanning.
Preparation is already included in registration, so never add it twice.
Use `--check` to validate a single block in a separate output file.

## Reading results

Use 12 blocks per case and four per dictionary. Each process times 12 scans for
native and managed competitors and 36 for Java and JNI in the native schedule.
Use only complete runs. Take the median of scans 4–12 within each process, then
the median over processes for each workload, engine and version. Divide competitor
time by rmatch time so values above one favor rmatch. Registration and the first
scan are separate measures. New CPU models, SDK builds and changes in other
activity can change timings.

## Matomo user agents

Prepare the [Matomo Device Detector](https://github.com/matomo-org/device-detector)
and [UA Parser](https://github.com/ua-parser/uap-cpp) sources using Python with
PyYAML. Retain their original licenses. This exercise checks distinct rule IDs
per user agent. Its results have a different unit from the span survey.

```sh
python3 -B tools/occasional/matomo_prepare.py --fetch --cache work/matomo-cache --data work/matomo
python3 -B tools/occasional/matomo_run.py --data work/matomo --out results/matomo-check \
  --rmatch work/base.jar --re2j work/re2j.jar --sizes 100 1000 --records 32 --scans 3
```

Omit `--sizes` and `--records` for the four standard sizes up to 10,000 rules
and all 793 records. After RE# preparation, add
`--resharp work/resharp/bench/matomo/MatomoResharp.dll --resharp-version 1.0.6 --runtime 10.0.11 --dotnet work/resharp/runtimes/10.0.11/dotnet`.
Its partitioned adapter processes groups of up to 128 rules.

The benchmark code is [MIT licensed](LICENSE). Upstream engines and datasets
retain their own licenses. This repository distributes source and verification
metadata only.
