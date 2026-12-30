# Precompiled JDK Pattern and rmatch RC2

This driver compares the public Java APIs in a single caller thread. Each JVM
runs one engine on one fixture. Both engines receive all the rules, compile
them once, and retain their compiled state for the lifetime of the process.
Neither uses JNI or a parallel matcher.

## Run one process

From the staged study root, use a JDK 21 compiler and the published
`no.rmz:rmatch:3.0.0-RC2` core JAR. The file used for this comparison has
SHA-256 `eb2e44e70b2719abd9b7aeafa899e1996a81636dc03c7b49298397307c1758ec`.
The launcher checks this before the study. Reuse the same compiled client
on JDK 21 and JDK 27.

```sh
mkdir -p classes answers
"$JAVA21/bin/javac" --release 21 -encoding UTF-8 -proc:none \
    -cp core.jar -d classes runner/CompareRegex.java
"$JAVA21/bin/java" -cp classes:core.jar CompareRegex \
    gold indexof fixtures/sanity-words answers/words.bin 0 0
"$JAVA21/bin/java" -cp classes:core.jar CompareRegex \
    check rmatch fixtures/sanity-words answers/words.bin 0 0
"$JAVA21/bin/java" -cp classes:core.jar CompareRegex \
    check jdk fixtures/sanity-words answers/words.bin 0 0
```

Use `CompareRegex MODE ENGINE FIXTURE_DIR GOLD_FILE WARM_MS MEASURED_MS [MAX_SCANS]`.
The study launcher manages separate process timeouts and the order of runs.

* `gold` performs one pass, checks the complete binary result against the
  independent fixture digest and count, and writes a **new** file. Use `indexof`
  for the dictionary oracle and `jdk` for the record replay.
* `check` compares a single full pass with the verified binary oracle. Both
  `gold` and `check` take zero for both millisecond budgets. Their times are
  diagnostic only.
* `time` measures setup and the first pass separately, then takes at least
  one warmup pass and three measured passes. Each phase stops when it reaches
  its own cumulative scan-time budget and minimum number of passes. A hard
  per-phase cap of `MAX_SCANS` (default 100,000) takes precedence. Use
  `200 400` for the normal budgets. `0 0 3` gives exactly one warmup pass and
  three measured passes after the first pass. A budget cannot interrupt a
  running scan. Use a wall-clock timeout in the outer launcher.

## Comparable work

The fixture directory name selects the workload. `patterns.txt` and
`names.txt` have one entry per rule ending in LF. A rule's zero-based
position identifies it, so duplicate patterns retain separate identities.
The expected output is headerless big-endian binary. The fixture files
`gold.sha` and `gold.count` specify its SHA-256 and tuple count.

### Gitleaks record presence

The full `gitleaks` fixture has all 221 content patterns, 239,738 ASCII
records, and 7,132,152 input characters excluding LF delimiters. Empty
records and carriage returns are data. `sanity-rules` exercises the same
patterns on constructed positives and negatives. `gitleaks-sample` is a
separate workload whose scores must remain separate from full-corpus results.

* **rmatch** uses `AsciiRuleSet.compile` with the original patterns and
  `matchingRulesInto` with the same caller-owned `BitSet` for each row.
* **JDK** compiles one `Pattern` per rule and creates a reusable `Matcher`
  for each. It clears one shared output `BitSet` for each row and calls
  `reset(row).find()` once per rule. Only presence matters. The
  `UNIX_LINES` flag preserves CR as record content and treats LF as the
  sole line terminator.
* The fixture producer supplies `patterns-java.txt` to express two rules
  in Java syntax. In rule 7, POSIX `[:alnum:]` inside a bracket expression
  becomes `A-Za-z0-9` on ASCII. In rule 117, the 34 Python-style named
  groups become noncapturing groups. These expressions use no
  backreferences and the callers request no captures. The driver verifies
  these exact spellings before setup. Both implementations retain the same
  rule order. These adaptations are specific to the pinned fixture.
* Both engines enumerate set bits in increasing order and append
  `(record, rule)` as two 32-bit integers, once per hit. This is a regex
  presence test. It omits other Gitleaks policies such as entropy and path
  filtering.

### Wuthering Heights literal spans

The `wuthering-1k` and `wuthering-10k` fixtures supply 1,000 and 10,000
literal words respectively. The whole book is one UTF-8 file. Each engine
scans the decoded Java String and reports every half-open UTF-16 span.
`sanity-words` checks duplicate expressions, nesting, self-overlap, a
supplementary character before a match and both CR and LF.

* **rmatch** registers an independent action per ID on
  `RMatch.newSingleMatcher()`. Each pass constructs a fresh
  `RMatch.stringBuffer(text)` and invokes `match`.
* **JDK** uses `Pattern.LITERAL`, one retained `Matcher` per word and
  `reset(text)` per sweep. Ordinary `find()` advances to the previous
  end. That is safe exactly when the word has no nonempty proper prefix
  equal to a suffix. If two occurrences overlap at distance *d*, the
  suffix beginning at *d* equals the prefix of length *length − d*.
  During setup the driver finds the smallest such positive shift.
  For words with a border it resumes with `find(previousStart + shift)`.
  This preserves self-overlaps while skipping impossible starts. The
  independent `indexof` oracle always advances one UTF-16 unit.
* Both engines append packed `(start, end)` pairs to growable primitive
  arrays indexed by rule. Each sweep resets their lengths and retains
  capacity. After timing, the driver sorts each rule's spans and checks
  every `(rule, start, end)` triple of 32-bit integers. It never merges
  nested or overlapping hits, deduplicates entries or reduces them to
  a count.

## What the timer includes

Setup covers creation of the engine and retained search state, pattern
compilation or registration, callback registration, JDK overlap analysis
and class initialization triggered in this phase. Lazy work on the first
scan remains in that scan. Fixture decoding, oracle loading, allocation of
the shared empty output collection and process startup precede setup.

Scan timings include resetting output sizes, performing the entire search,
collecting each result and growing output buffers as needed. The same
buffers are reused. Sorting, verification, logging and scheduling the next
pass are outside each timer. Every timed pass must match the full oracle
before it can be counted. Setup plus first pass measures the first job
inside an already running JVM.

The driver flushes JSON Lines to standard output. A `begin` event names
the next phase and zero-based index. Each completed `scan` reports its
duration in nanoseconds, hit count and successful verification. The
`complete` event includes `setup_ns`, `first_ns`, `warm_ns`, `times_ns`,
`hits` and `sha256`. If a timeout interrupts a pass, keep the partial
stream as a diagnostic. Score only successful processes with a final
`complete` event.
