"""Paired RE# strategies for the 32 disjoint sherlock-casing rules."""
import argparse
import csv
import json
from pathlib import Path
from statistics import median

if __package__:
    from . import build, compare, fixtures, run
else:
    import build
    import compare
    import fixtures
    import run

CASE = "sherlock-casing"
MODES = ("single", "union")
BLOCKS = 12


def schedule(versions):
    if not versions or any(v not in build.RUNTIMES for v in versions) or len(versions) != len(set(versions)):
        raise ValueError("Use distinct, pinned runtime versions")
    for block in range(BLOCKS):
        start = (block // 2) % len(versions)
        order = versions[start:] + versions[:start]
        for version in (order[::-1] if block % 2 else order):
            # Keep each pair adjacent. Each mode goes first in six blocks per version.
            for mode in (MODES[::-1] if (block + versions.index(version)) % 2 else MODES):
                yield block, version, mode


def summarize(rows):
    head, *trials, end = rows
    jobs = list(schedule(head["runtimes"]))
    if (head["kind"] != "meta" or head["schedule"] != "casing-1" or head["sdk"] != build.SDK
            or head["resharp_version"] != build.ENGINE or head["index_sha256"] != fixtures.INDEX_SHA256
            or head["host"] not in ("apple", "linux") or not head["suite_commit"]
            or any(head["binaries"].get(k) != v for k, v in build.ASSEMBLIES.items())
            or end["kind"] != "complete" or end["processes"] != len(jobs)):
        raise ValueError("Incorrect version, fixture, dependency or run length")
    by_mode = {}
    spec = run.reference()[CASE]
    for (block, version, mode), row in zip(jobs, trials, strict=True):
        if (row["kind"], row["workload"], row["block"], row["dotnet_version"], row["mode"],
                row["resharp_version"]) != ("trial", CASE, block, version, mode, build.ENGINE):
            raise ValueError("Unexpected trial or pair order")
        if run.check(row, spec) != row["us"]:
            raise ValueError("Inconsistent scan time")
        by_mode.setdefault((version, mode), []).append(compare.phases(row))
    for version in head["runtimes"]:
        left, right = (by_mode[version, m] for m in MODES)
        for phase in left[0]:
            a = [r[phase] for r in left]
            b = [r[phase] for r in right]
            change = [100 * (y/x - 1) for x, y in zip(a, b, strict=True)]
            yield dict(host=head["host"], workload=CASE, resharp_version=build.ENGINE,
                       dotnet_version=version, phase=phase, blocks=len(change),
                       single_us=median(a)/1000, union_us=median(b)/1000,
                       union_delta_pct=round(median(change), 6),
                       union_faster=sum(delta < 0 for delta in change), ties=change.count(0))


def measure(work, out, versions):
    jobs = list(schedule(versions))
    spec = fixtures.verify(work / "workdata")[CASE]
    binaries = build.binaries(work)
    if {**build.source_identity(), "binaries": binaries} != json.loads((work / "binaries.json").read_bytes()):
        raise ValueError("Prepare the adapters again")
    hosts = {v: build.runtime(work, v) for v in versions}
    out.mkdir(parents=True, exist_ok=False)
    with (out / "raw.jsonl").open("x") as file:
        def record(**fields):
            print(json.dumps(fields, separators=(",", ":"), allow_nan=False), file=file, flush=True)
        record(kind="meta", schedule="casing-1", host=build.host(), sdk=build.SDK,
               runtimes=versions, resharp_version=build.ENGINE, started_utc=run.utc(),
               index_sha256=fixtures.INDEX_SHA256, binaries=binaries, **run.provenance())
        for block, version, mode in jobs:
            start = run.utc()
            result = run.invoke(hosts[version], "driver", work, CASE, mode, spec, version)
            record(kind="trial", workload=CASE, block=block, dotnet_version=version,
                   mode=mode, resharp_version=build.ENGINE, started_utc=start, **result)
        record(kind="complete", ended_utc=run.utc(), processes=len(jobs))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--verify", action="store_true", help="Check recorded trials offline")
    parser.add_argument("--work", type=Path, default=run.ROOT / "work/resharp")
    parser.add_argument("--resharp", choices=[build.ENGINE])
    parser.add_argument("--runtime", action="append", choices=list(build.RUNTIMES))
    args = parser.parse_args()
    if args.verify:
        if args.runtime or args.resharp:
            parser.error("Verification uses the versions recorded in raw.jsonl")
    else:
        if not args.resharp or not args.runtime:
            parser.error("Specify --resharp and at least one --runtime")
        measure(args.work.resolve(), args.out, args.runtime)
    with (args.out / "raw.jsonl").open() as file:
        table = list(summarize(list(map(json.loads, file))))
    dest = args.out / "comparison.csv"
    if args.verify:
        with dest.open(newline="") as file:
            if list(csv.DictReader(file)) != [{k: str(v) for k, v in row.items()} for row in table]:
                raise ValueError("Invalid summary")
    else:
        with dest.open("x", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=table[0], lineterminator="\n")
            writer.writeheader()
            writer.writerows(table)
    print("Verified", len(table), "runtime/phase results")


if __name__ == "__main__":
    main()
