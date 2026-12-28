# Is this an idiomatic way to benchmark RE#?

We welcome corrections from RE# users and maintainers. Our question is how
quickly an application can enumerate **every rule ID and matching span** on
these inputs. We would especially like to know where our adapter does work
that RE# can do more directly. [Suggest a change](https://github.com/la3lma/rmatch-benchmarks/pulls)
or [open an issue](https://github.com/la3lma/rmatch-benchmarks/issues).

[Published comparison](https://la3lma.github.io/rmatch-performance-measurements/simd.html) ·
[Workload definitions and expected answers](cases.json) ·
[Timing and selection](run.py) · [Paired analysis](compare.py)

## Which path should we use?

For repeated scans, use `--casing union` for the guarded Sherlock case.
In the [paired comparison](https://la3lma.github.io/rmatch-performance-measurements/resharp.html)
it reduced the time for scans 4–12 in all 96 pairs across two hosts and four
.NET runtimes. On the AMD machine with .NET 11.0.1, the first scan took
61% longer and registration plus 12 scans took 3% longer. Please tell us if
another strategy can improve either phase while preserving the same results.

## Where to look first

| Cases | Measured strategy | Question for reviewers |
|---|---|---|
| [15 ordinary workloads](driver/Program.cs) | Compile one expression per rule with `HighThroughputDefaults`. Enumerate and dispose `ValueMatches` over the same UTF-16 input for each rule. Escape underscores that are literal in these fixtures. | Is there a faster multi-pattern or callback interface that preserves all rule IDs, even if rules match at the same position? |
| [rust-structure-full](overlap/Program.cs) | For each reported match, call `LongestEnd` on the full suffix at every interior start skipped by the iterator. This is specific to the nonempty, assertion-free patterns here. | Can we ask RE# for overlapping starts directly, including matches that extend beyond the previous end? |
| [Wuthering 1k and 10k](group/Program.cs) | Combine compatible literals in groups of at most 128. Reject containment and suffix/prefix overlap within a group. Charge grouping to registration and matched-text lookup to scanning. | Can we recover IDs more cheaply or choose a better grouping strategy? |

**A concrete example is sherlock-casing.** The historical `single` strategy
scans the 32 spellings of SHERL separately. The same driver can combine the
disjoint spellings in one guarded `union` search and recover each rule ID.
Both paths must reproduce all 102 spans.

## Reproduce the reference

From the repository root on macOS arm64 or Linux x64, use Python 3.11+, git,
curl and tar. The first two commands retrieve pinned dependencies and corpora
in a clean clone. The build uses SDK 10.0.400, target net10.0 and FSharp.Core
10.1.400. Each timed process requests an exact runtime with roll-forward disabled.

```sh
r=tools/occasional/resharp
python3 -B "$r/fsharp.py" --fetch
python3 -B "$r/run.py" prepare --fetch --install-sdk --resharp 1.0.6 --runtime 10.0.11
python3 -B "$r/run.py" run --resharp 1.0.6 --runtime 10.0.11 --casing single --out results/resharp-1.0.6-net-10.0.11
python3 -B "$r/run.py" verify --out results/resharp-1.0.6-net-10.0.11
```

## Use the union in the 18-workload survey

After the same preparation, select `--casing union` on the standalone runner.
It changes only sherlock-casing. The other 17 workloads, trial order and
correctness checks are unchanged.

```sh
r=tools/occasional/resharp
python3 -B "$r/run.py" run --resharp 1.0.6 --runtime 10.0.11 --casing union --out results/resharp-1.0.6-net-10.0.11-union
python3 -B "$r/run.py" verify --out results/resharp-1.0.6-net-10.0.11-union
```

Omitting `--casing` retains `single`. New runs print the selection and record
it in the `resharp-18-v3` header and the CSV `casing` column. This column
identifies the survey strategy. Each raw trial records its actual driver
and mode. Verification derives the expected routes from the header and
rejects mismatches. Earlier `resharp-18-v2` files retain their original
CSV schema and verify only with the historical single route.
The separate managed engine rotation still uses `single`.

To inspect just the two casing paths after preparation, run the following.
This diagnostic executes one fresh process per mode. A timing claim calls
for repeated, counterbalanced trials.

```sh
w=work/resharp
for mode in single union
do
  "$w/runtimes/10.0.11/dotnet" exec --roll-forward Disable --fx-version 10.0.11 \
    "$w/bench/driver/Driver.dll" "$w/workdata/sherlock-casing" "$mode" 12
done
```

## What the clock includes

1. Launch, file reads and strict UTF-8 decoding precede the timers. Registration
   includes adapter construction and expression compilation. Lazy work incurred
   while searching remains in the measured scan.
2. Each process times 12 scans. Each enumeration counts hits. We check the
   total after each timer. A separate untimed replay hashes the sorted multiset
   of `ruleID:start:end` lines with LF endings. Rule IDs start at one, positions
   at zero, and ends are exclusive UTF-16 offsets. Duplicate hits matter.
   A wrong count or digest invalidates the result.
3. The headline number is the median across processes of the median of scans
   4–12 in each process. This measures early reuse and makes no assumption
   that compilation has stabilized. There are 12 processes per workload per
   runtime, four per dictionary. A smoke run checks one block only.
4. The published December 28 comparison uses RE# **1.0.6** on **.NET 10.0.11**.
   It interleaved managed engines. The standalone runner reproduces the RE#
   work separately. A runtime study pairs versions by block with rotating and
   reversed order. To repeat it, pass `--runtime 10.0.11 --runtime 10.0.16
   --runtime 11.0.1 --runtime 10.0.6` to both prepare and run. Use a fresh run
   directory. Omit `--install-sdk` if already prepared. The assembly target is
   held constant across all four runtimes.

A useful review can address API choice, warmup, grouping, the timing boundary
or any unintentional cost. Please include the package and runtime versions
and the input name. If a proposed method changes what is reported, describe
that change so we can measure it as a separate task.

## Compare the two strategies in 12 paired blocks

After preparation, run these commands. Repeat `--runtime` for other prepared
versions. Each pair uses the same runtime, input, adapter build and span oracle.
Each strategy goes first six times. The CSV reports the medians separately
from the median of within-pair changes. Negative changes favor the union.
Each word starts with S or s and none contains a second S or s, so matches
cannot overlap. The driver checks the entire 32-word set and restores rule IDs
inside the timed loop. This argument does not generalize to arbitrary sets.

```sh
python3 -B tools/occasional/resharp/casing.py --resharp 1.0.6 --runtime 10.0.11 --out results/casing-1.0.6-10.0.11
python3 -B tools/occasional/resharp/casing.py --verify --out results/casing-1.0.6-10.0.11
```
