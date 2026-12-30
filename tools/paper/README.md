# The RE# paper workloads

[Results by CPU and JDK](https://la3lma.github.io/rmatch-performance-measurements/paper.html) ·
[Aggregate CSV](https://la3lma.github.io/rmatch-performance-measurements/paper.csv) ·
[Cases and checksums](cases.json) ·
[Timed runner revision](https://github.com/la3lma/rmatch-benchmarks/tree/64000bdc60dd2fbdd12df0375d63380e79ce6d00/tools/paper)

How fast can each engine count **non-overlapping** matches or sum their
lengths? Start with ten literal searches. Compare all 27 curated Rebar
inputs from [Varatalu, Veanes and Ernits, POPL 2025, §6.1](https://doi.org/10.1145/3704837)
or add 14 selected extensions from the [authors’ artifact](https://doi.org/10.5281/zenodo.13937348).

These are independent adapters and new measurements. The paper used its
own RE# assemblies on .NET 9, a different harness and an aggregate throughput
score. Here a case earns a comparison only if the engines also return the
same ordered spans on this input. The [18-workload survey](../../README.md)
asks for overlapping results with rule identity and has its own report.

| Stage | Cases | Question |
| --- | ---: | --- |
| 1 | 10 | How quickly can you find a name or five alternatives in English, Russian and Chinese subtitles? |
| 2 | 8 | What changes for words, character classes and bounded repetitions? |
| 3 | 3 | How does a failing first alternative scale with input length? |
| 4 | 6 | What happens with dates, a dictionary and the Cloudflare expressions? |
| 5, separate | 14 | How do the revised date and dictionary, Monster and long-match extensions behave? |

The extensions are a subset. We left out other families, including ones
that need intersection, complement or lookarounds. Every selected case
stays in the results even if a runner cannot complete it.

[Russian subtitle diagnostic](russian/README.md) · The four literal searches
on Russian text already run in the suite. Three further searches depend on
Unicode word boundaries or letter categories. The separate Java adapter
charges character classification on every scan and checks every span.
Its timings stay outside the paper scores.

## Which code runs?

| Engine | Measured search |
| --- | --- |
| [rmatch 3.0.0-RC2](java/README.md) | Register one expression. Collect callbacks, order them if necessary and keep the longest match at the next available start. The timer includes this reduction. |
| [Opt-in JNI](java/README.md) | Try two predetermined plans alongside Java on both JDKs. The Chinese literal uses `wide`. The English five-name expression uses five separate registrations with `events.LiteralSets`. Other cases have no JNI sample. No automatic selection. |
| [RE# 1.0.6 on .NET 10.0.11](resharp/README.md) | Use `HighThroughputDefaults` and `Count`, or sum the lengths from `ValueMatches`. |
| [Rust regex 1.10.2](rust/README.md) | Follow [Rebar’s rust/regex adapter](https://github.com/BurntSushi/rebar/blob/11a62af1c9175654aa8bdf4135fc2912bc36c3ff/engines/rust/regex/main.rs) and use the `regex-automata` 0.4.3 meta engine’s `find_iter`. |

The [Java notes](java/README.md#pattern-semantics) describe the line-boundary
translations for Cloudflare, Monster context and long matches. The JNI modules
come from [this source revision](https://github.com/la3lma/rmatch/tree/554627b16e7e1dc9ac4d6adf1a43c87852bf0fb8/rmatch-jni).
Both module trees match the RC2 tag. Every JNI scan including replay must
enter native code, and the wide scanner must report zero string copies.

## Run the ten literals first

Use a native Apple Silicon or x86-64 Linux shell, Python 3.11+, Bash,
Git, curl, tar, a C11 compiler, Cargo, two JDKs and .NET SDK 10.0.400
with runtime 10.0.11. The report used Temurin 21.0.13.1+2 and 27.0.1.1+4
and Rust 1.97.0. Use a clean checkout and absolute paths. Start at the
repository root. Choose a new work directory for each run.

```bash
set -euo pipefail
export JAVA21=/absolute/path/to/jdk21 JAVA27=/absolute/path/to/jdk27
export DOTNET="$(command -v dotnet)"
export RMATCH_SOURCE="$PWD/work/rmatch"
mkdir -p work
git clone https://github.com/la3lma/rmatch.git "$RMATCH_SOURCE"
suite="$PWD/tools/paper"
rev=$(git rev-parse HEAD)
work="$PWD/work/paper"
bash "$suite/build.sh" "$work"
python3 -B "$suite/prepare.py" "$work/data" --fetch-baseline
```

[build.sh](build.sh) verifies the Maven Central JAR, builds the two JNI
modules from Git, compiles the Java and managed drivers and builds the Rust
driver in release mode with the lockfile. The shared [F# package helper](../occasional/resharp/fsharp.py)
can download a large pinned SDK bottle. If you already have the original
package, run it with `--package /path/to/FSharp.Core.10.1.400.nupkg`
before the build. The helper verifies the package either way.

[prepare.py](prepare.py) fetches pinned UTF-8 sources from
[upstream Rebar](https://github.com/BurntSushi/rebar/tree/11a62af1c9175654aa8bdf4135fc2912bc36c3ff)
and verifies both the source and the transformed data. The 27 pairs of
patterns and inputs match the exported artifact byte for byte.

To include **stage 5**, replace the last command above with
`python3 -B "$suite/prepare.py" "$work/data" --rebar /path/to/rebar`.
Use the Git tree exported by `04-export-benchmark-suite.sh` in the
[artifact instructions](https://zenodo.org/api/records/13937348/files/README.md/content),
including commit `324756cefe703d3a0c582ce42dc149a69cadd8a9`. The runner reads
blobs from that commit without executing the artifact’s benchmark binaries.

Continue in the same shell. The smoke check runs one scan per phase
and an untimed replay. The measured run always starts new processes.

```bash
cd "$work"
unset JAVA_TOOL_OPTIONS JAVA_OPTS JDK_JAVA_OPTIONS _JAVA_OPTIONS CLASSPATH
export DOTNET_MULTILEVEL_LOOKUP=0 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
out=$(python3 -B "$suite/environment.py")
python3 -B "$suite/run.py" 1 smoke.jsonl --commit "$rev" --smoke
python3 -B "$suite/run.py" 1 "$out/stage1.jsonl" --commit "$rev"
python3 -B "$suite/summarize.py" "$out" --stages 1 --out literals.csv
```

Check for `comparable=yes` in all 44 rows of `literals.csv`. To finish
the curated suite, continue with the next three stages. Add `5` to the
array only if you prepared the extensions.

```bash
more=(2 3 4)
for stage in "${more[@]}"; do
  python3 -B "$suite/run.py" "$stage" "$out/stage$stage.jsonl" --commit "$rev"
done
python3 -B "$suite/summarize.py" "$out" --stages 1 "${more[@]}" --out results.csv
```

For both machines, pass `records/apple records/linux` together before
`--stages`. The summarizer also reads gzip-compressed JSONL. It checks
the revision, schedule, fingerprints, sample medians, answers and native
counters. [environment.py](environment.py) records the CPU, runtime versions, commit
and binary hashes in `provenance.json` for local review. Keep it with
the JSONL and review the metadata before sharing.

## What counts as a comparison?

1. [run.py](run.py) rotates and reverses the engine order across six
   blocks, with a fresh process per case and configuration in each block.
   Each process compiles once and runs 200 ms of warmup and 400 ms of
   measurement, each with a minimum of one scan and a cap of 100,000.
   A 30-second limit applies to the **whole process**, including startup,
   compilation and replay. A timeout or error retires that configuration
   for the case. No time is imputed.
2. Each scan must give the same count or length sum. Rust counts bytes,
   Java and RE# count UTF-16 units. Where the artifact provides an
   engine-specific answer, check it in that engine’s units.
3. An untimed replay emits half-open spans. The runner converts boundaries
   to UTF-8 byte offsets and hashes the ordered pairs. A single mismatch,
   unsupported expression, error or timeout removes the case from the
   ranking for that CPU. Successful timings remain visible. Agreement
   is evidence for the given input only.
4. [summarize.py](summarize.py) takes the median scan time in each process
   and the median of those six medians. MB/s uses original input bytes
   and decimal megabytes. Setup, file I/O and the replay are outside the
   scan timer. Tiny differences in medians need repeated trials.

Have a faster idiomatic way to get the same answer? [Send a pull request](../../CONTRIBUTING.md)
with the adapter change and the cases it affects. Keeping the replay
makes it possible to compare both implementations directly.
