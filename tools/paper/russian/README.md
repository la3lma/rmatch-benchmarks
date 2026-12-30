# Russian subtitle searches in pure Java

[Diagnostic results](https://la3lma.github.io/rmatch-performance-measurements/paper.html#russian) · [Java adapter](Cyrillic.java) · [Fixture definitions](../cases.json)

Can rmatch find the same spans as RE# and Rust regex on these three searches?
This separate experiment times a Java adapter on every scan. The original
paper suite still excludes the three cases from the rmatch score.

| Original expression | Russian subtitle lines | Non-overlapping matches |
|---|---:|---:|
| `\b\w+\b` | 2,500 | 11,478 |
| `\b\w{12,}\b` | 2,500 | 211 |
| `\p{L}{8,13}` | 5,000 | 3,475 |

rmatch uses ASCII word boundaries and lacks Unicode property syntax.
The adapter classifies each character as a word character or a letter,
depending on the search. It writes `X` for a member and a space otherwise.
These subtitle samples use only the Unicode Basic Multilingual Plane, so
positions stay unchanged. The adapter rejects surrogate code units.
It runs the two word expressions on the mapped text and uses
`[A-Z]{8,13}` for the letter search. No JNI is involved.

## Verify the matches

Start in the benchmark repository root with Python 3.11+, curl, Git and
a JDK 21 or 27 on PATH. Set `JAVA_HOME` to that JDK and use a new directory.

```bash
set -euo pipefail
work="$PWD/work/russian"
mkdir -p "$work/classes"
python3 -B tools/paper/prepare.py "$work/data" --fetch-baseline
python3 -B tools/paper/russian/verify.py "$work" --inputs-only

git clone https://github.com/la3lma/rmatch.git "$work/rmatch"
git -C "$work/rmatch" checkout --detach a21f1745d31970bf25fdb6b694a989db66298257
(cd "$work/rmatch" && ./mvnw -q -pl rmatch -am -DskipTests package)
cp "$work/rmatch/rmatch/target/rmatch-3.0.0-RC2.jar" "$work/core.jar"
javac -encoding UTF-8 --release 21 -proc:none -cp "$work/core.jar" \
  -d "$work/classes" tools/paper/russian/Cyrillic.java
python3 -B tools/paper/russian/verify.py "$work"
```

If you already prepared the [paper fixtures](../README.md), reuse their
`data` directory and skip the fetch. The adapter reads only the three
Russian cases from the pinned [OpenSubtitles sample](https://github.com/BurntSushi/rebar/blob/11a62af1c9175654aa8bdf4135fc2912bc36c3ff/benchmarks/haystacks/opensubtitles/ru-sampled.txt).

**Check the revision.** The [tested main commit](https://github.com/la3lma/rmatch/commit/a21f1745d31970bf25fdb6b694a989db66298257)
still used an RC2 filename. The published Maven Central RC2 is a different build.
Our main JAR had SHA-256 `cf7f79d44fddd668639926acb3f7fe76980a7dbbf7c38e2f4720e822c9b2459c`.
The verifier prints your JAR digest and checks the model answer, span count,
total UTF-16 length and every ordered span through the [paper decoder](../run.py).
The byte-span digest uses UTF-8 offsets, so engines with different length units
can agree on every match.

Add `--measure` to the last command for one fresh JVM per case, with 200 ms
warmup and 400 ms measurement targets. The timer includes character mapping,
callback collection, any sorting and leftmost-longest overlap removal. Loading,
registration and final span verification are separate. The report compares
12 fresh processes per configuration. A single local run checks the adapter.
