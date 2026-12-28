# rmatch benchmarks

**[View the published benchmark results on GitHub Pages](https://la3lma.github.io/rmatch-performance-measurements/)**

[18 workloads · pure Java and opt-in JNI](https://la3lma.github.io/rmatch-performance-measurements/simd.html) ·
[RE# runtimes and search strategies](https://la3lma.github.io/rmatch-performance-measurements/resharp.html) ·
[221 Gitleaks rules](https://la3lma.github.io/rmatch-performance-measurements/gitleaks.html)

[Review the RE# code](tools/occasional/resharp/REVIEW.md) ·
[Read the rmatch API](https://github.com/la3lma/rmatch) ·
[Contribute a benchmark change](CONTRIBUTING.md)

This repository contains the runnable benchmark sources. It covers the 18-workload
survey, [Gitleaks record and rule detection](gitleaks/README.md) and the separate
[Matomo user-agent test](#matomo-user-agents). The published study used native
Apple Silicon and Linux x86-64. New observations belong in a fresh local directory.
Keep the source revision, input hashes and runtime versions with each result.

[Contributions and review](CONTRIBUTING.md) are welcome. In particular, we want
idiomatic uses of each engine that preserve the result contract. See the
[paired Sherlock casing comparison](tools/occasional/resharp/REVIEW.md#compare-the-two-strategies-in-12-paired-blocks).

## Start with one workload

On Apple Silicon, check that `python3 -c 'import platform; print(platform.machine())'`
prints `arm64`. Use a native Python or `arch -arm64 python3` on a universal
installation. The native schedule checks the host architecture.

Use Python 3.11+, Git, curl and a JDK 21 or newer. Run these commands from the
repository root. The offline checks are independent of downloads and Java.

```sh
python3 -B tools/occasional/check.py
```

For comparable inputs, use the pinned [rmatch revision](https://github.com/la3lma/rmatch/commit/507dd2ff5b792e07ec142a8913e5a91f10dd74af).
This source revision includes APIs added after 3.0.0-RC1. Use Maven's wrapper with
a JDK accepted by that revision. The published Java measurements used JDK
21.0.13.1 and 27.0.1.1. Keep the JAR from the same revision as the JNI source.

```sh
mkdir -p work results
git clone https://github.com/la3lma/rmatch.git work/rmatch
git -C work/rmatch checkout --detach 507dd2ff5b792e07ec142a8913e5a91f10dd74af
(cd work/rmatch && ./mvnw -q -pl rmatch -am -DskipTests package)
cp work/rmatch/rmatch/target/rmatch-3.0.0-SNAPSHOT.jar work/base.jar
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

The historical survey uses `--casing single`. To run the same 18 workloads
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
and native block scanners. The two dictionaries use the ordinary Java result
in both views. Other JNI routes check that each scan took the intended native
path. Scans use one worker. The Java and RE2 replay checks include rule ID,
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
