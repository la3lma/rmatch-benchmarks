# Many precompiled Java patterns versus rmatch 3.0.0-RC2

[Measured results](https://la3lma.github.io/rmatch-performance-measurements/#jdk-rc2) · [Java driver](runner/CompareRegex.java) · [Run protocol](launcher/README.md)

Can a caller that needs **every rule ID** benefit from compiling a set? The JDK baseline keeps a compiled `Pattern` and a reusable `Matcher` for every rule. Both implementations run on one caller thread with JNI off.

| Job | What a correct answer contains |
| --- | --- |
| 221 Gitleaks content rules | A reusable bit set of all matching rule IDs for each of 239,738 ASCII lines. Two expressions use equivalent JDK spellings for this presence test. |
| 1,000 and 10,000 dictionary entries | All rule IDs and half-open UTF-16 spans in the same book, including nested and overlapping occurrences. |

A single alternation can answer a different question, such as whether anything matched. It can also hide a second rule that matched at the same position. This study makes no speed claim for a single regex. Contributions that preserve the full answers are welcome.

## Try it on one machine

Use a JDK 21 installation and Python 3.11 or newer. Set `JAVA21` to the JDK home. Download the five unmodified [inputs listed under sources](fixtures/manifest.json) into a local directory and set `INPUTS` to its absolute path. From this folder, create a new working directory outside the checkout.

```sh
umask 077
work=$(mktemp -d)
python3 -B fixtures/prepare.py --out "$work" \
  --book "$INPUTS/wuthr10.txt" --vocab "$INPUTS/real-words-in-wuthering-heights.txt" \
  --toml "$INPUTS/gitleaks.toml" --rust "$INPUTS/rust-src-tools-3b0d4813.txt" \
  --jar "$INPUTS/rmatch-3.0.0-RC2.jar"
cmp fixtures/manifest.json "$work/fixtures/manifest.json"
cp -R runner launcher verify.py "$work/"
cd "$work"
mkdir classes answers
"$JAVA21/bin/javac" --release 21 -encoding UTF-8 -proc:none \
  -cp core.jar -d classes runner/CompareRegex.java
python3 -B verify.py --classes classes
compare() { "$JAVA21/bin/java" -cp classes:core.jar CompareRegex "$@"; }
compare gold indexof fixtures/wuthering-1k answers/book.bin 0 0
compare check jdk fixtures/wuthering-1k answers/book.bin 0 0
compare check rmatch fixtures/wuthering-1k answers/book.bin 0 0
```

For a single-process timing, run `compare time jdk fixtures/wuthering-1k answers/book.bin 200 400` or replace `jdk` with `rmatch`. Each process emits JSON Lines. The [driver guide](runner/README.md) explains what the timer covers and how to check Gitleaks answers. Keep raw output local. It includes machine-specific paths and identifiers.

## Reproduce the paired study

Follow the [two-host instructions](launcher/README.md) with identical class files and inputs on both hosts. The launcher checks the JDK builds, native architecture, RC2 artifact and all expected answers before timing. It also requires both hosts' verification receipts. Use the documented time limits for long jobs. The [fixture notes](fixtures/README.md) explain the original sources, reproducible hashes, syntax conversions and the separate hit-enriched control.


After a complete paired study, run `python3 -B verify.py --classes classes results/jdkregex`
to rederive the phase measurements from each process log. This audit rejects
incomplete studies. The launcher keeps their partial evidence for inspection.
