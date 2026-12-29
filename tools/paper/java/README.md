# rmatch 3.0.0-RC2 paper adapter

Run one JVM per case and configuration. [Paper.java](Paper.java) accepts
`Paper CASE_DIR WARMUP_MS MEASURE_MS java|jni`. It needs the RC2 core and
the `wide` and `events` jars at compile time. Only the explicit JNI runs
need the corresponding native libraries.

| Configuration | Case | Registration |
| --- | --- | --- |
| `java` | Every supported case | One expression with `RMatch.newSingleMatcher()`, including alternatives |
| `jni` → `wide` | `curated/01-literal/sherlock-zh` | One Chinese literal with `WideMatchers.newSingleMatcher()` |
| `jni` → `literals` | `curated/02-literal-alternate/sherlock-en` | **Planned literal set** with `LiteralSets.newSingleMatcher()`. Split the single alternation into five distinct literal registrations and reduce their combined matches |

The case metadata specifies the plan. The adapter never calls the automatic
selector. For every other case reuse the Java result. A JNI run must enter
native code once per warmup, measured scan and replay. The wide scanner can
fall back after entering native code if the JVM copies the string, so a
nonzero wide copy count also invalidates that run.

## What a sample counts

RC2 reports the longest nonempty match at every start, including overlapping
starts. This adapter measures a different task from the overlapping span
suite. Each timed search includes callback collection and reduction to
**leftmost-longest, non-overlapping** matches. For example, `a|aa` on `aaa`
keeps `[0,2)` and `[2,3)`. The answer is 2 for `count` and 3 for `count-spans`.
Offsets and lengths use UTF-16 code units.

The adapter reuses a packed array of all callbacks. It sorts by ascending
start and descending end only if callbacks arrive out of order. A linear
pass then keeps the earliest available match and skips starts inside it.
An expression with many overlapping starts still pays for every callback.

Each phase runs at least once and stops at the time budget or 100,000 scans.
The compile field covers matcher creation and registration. File reading,
input preparation, result checks, native counter reads and output stay outside
the scan timer. A separate replay writes half-open spans in document order
so the caller can check exact results even when two totals agree.

## Pattern semantics

The adapter preserves UTF-8 input and pattern line endings and uses RC2's
`(?i)` prefix for case-insensitive matching. It rejects Unicode word
boundaries, Unicode shorthand classes and property escapes that RC2 cannot
represent. RC2 dot matches line feeds. For the two simplified Cloudflare
cases only, if the input contains LF and the expression is exactly
`.*.*=.*`, the adapter replaces each dot with a negated class containing
an actual LF. This preserves the trailing newline in the long fixture
without counting it as part of the match.
