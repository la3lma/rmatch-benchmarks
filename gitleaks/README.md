# Gitleaks content-rule replay

Run these examples from the root of the source snapshot with Python 3.11 or newer. The Java adapters use the three ASCII rule APIs in rmatch. Separate native executables use RE2::Set or a block-mode Vectorscan or Hyperscan database.

## Supply the public inputs

```sh
python3 -B tools/occasional/resharp/fixtures.py --work work/resharp --fetch
curl -fsSL --proto '=https' https://raw.githubusercontent.com/gitleaks/gitleaks/v8.30.1/config/gitleaks.toml -o work/gitleaks.toml
set -- --rules work/gitleaks.toml --corpus work/resharp/workdata/rust-structure-full/corpus.bin
```

The following examples use `"$@"` from that same shell. The driver checks hashes before running. It reads all 221 regex entries in order from Gitleaks v8.30.1, preserving two IDs with the same expression and skipping the single path-only rule. It splits the full Rebar Rust tools text on LF and excludes 225 non-ASCII records. The 239,738 remaining lines contain 7,132,152 ASCII bytes excluding separators. Each record starts a separate match. This measures content matching only. It does not evaluate path constraints, keywords, allowlists or entropy thresholds.

## Java

Set `JAVA_HOME` and `RMATCH_JAR` to a full JDK and the matching modular rmatch core JAR. The following run uses JDK 21.0.13.1. Repeat with JDK 27.0.1.1, changing both the JDK directory and version. Use the actual full source commit for your JAR. The example uses the public merge revision. The runner saves that declaration, the JAR hash and the runtime's own version string.

```sh
jdk=21.0.13.1
revision=507dd2ff5b792e07ec142a8913e5a91f10dd74af
for api in ordinary reusable batch; do
  python3 -B gitleaks/run.py "$@" --java-home "$JAVA_HOME" --jdk "$jdk" \
    --jar "$RMATCH_JAR" --version "$revision" --engine "$api" \
    --processes 16 --out "results/git-$jdk-$api"
done
```

The adapters call `matchingRules`, `matchingRulesInto` with one caller-owned BitSet, or `matchingPairs`. All three verify ordered pairs of zero-based record and rule indices. The first two enumerate set bits and the third reads pairs from the returned list. Input loading and adapter compilation occur outside the measured phases.

## Native

Build [RE2 2026-12-08 with Abseil 20260817.0](../re2/README.md) first. Run eight fresh processes on Apple or eighteen on Linux. Set the process count to one for a smoke test. The RE2 version is the declared source tag. The runner records a digest of your binary and requires the 1 GiB RE2::Set budget.

```sh
python3 -B gitleaks/run.py "$@" --engine re2-set --version 2026-12-08 \
  --native re2/obj/re2-set --processes 8 --out results/git-re2
```

For native Apple Silicon use Vectorscan 5.4.14. Set `VS` to its prefix with `include/hs` and `lib/libhs.a`.

```sh
clang -arch arm64 -std=c11 -O3 -I"$VS/include" -c gitleaks/hs.c -o work/git-hs.o
clang++ -arch arm64 work/git-hs.o "$VS/lib/libhs.a" -o work/git-vectorscan
python3 -B gitleaks/run.py "$@" --engine vectorscan --version 5.4.14 \
  --native work/git-vectorscan --processes 8 --out results/git-vectorscan
```

For Linux use Hyperscan 5.4.2 with an AVX2 build and an AVX-512 VBMI build, on compatible hardware. Set `HS_ROOT` to the directory with common `include/hs` headers and `avx2/lib` and `avx512/lib` subdirectories. The runner checks the database version, mode and CPU features before accepting either result.

```sh
gcc -std=c11 -O3 -I"$HS_ROOT/include" -c gitleaks/hs.c -o work/git-hs.o
for build in avx2 avx512; do
  g++ work/git-hs.o "$HS_ROOT/$build/lib/libhs.a" -o "work/git-$build"
  python3 -B gitleaks/run.py "$@" --engine "hs-$build" --version 5.4.2 \
    --native "work/git-$build" --processes 18 --out "results/git-$build"
done
```

## Interpret a replay

Use a new output directory for each invocation. Each process registers once, then scans 36 times for Java or 12 for native. Every pass must produce identical results. The driver verifies the SHA-256 of all 14 ordered record and rule pairs. No matching text is saved. The adapters are the measurement code used by the survey. This portable launcher isolates one configuration per invocation. The original experiment rotated configurations and also ran separate positive controls. This replay does not reproduce that ordering or those auxiliary controls.

`raw.jsonl` contains metadata and individual nanosecond timings. A complete run produces `summary.json`. First, repeat, late and sustained refer to pass 1, passes 2–3, passes 4–12 and, for Java, passes 25–36. Each window uses the median within a process followed by the median across processes. Compare engines using the same window. Throughput counts record bytes in decimal MB/s. Job times include registration.
