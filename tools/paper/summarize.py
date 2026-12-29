"""Validate a complete paper stage and export aggregate timings without raw traces."""
import argparse
import csv
import gzip
import json
from pathlib import Path
import random
import re
from statistics import median

if __package__:
    from .run import N, WARM, MEASURE, arms, require
else:
    from run import N, WARM, MEASURE, arms, require

HERE = Path(__file__).resolve().parent
HEADER = ("host stage case model bytes jdk engine route status blocks "
          "median_us mb_s hits comparable").split()
BAD = {"timeout", "error", "unsupported"}


def checked_time(row, case):
    """Recompute one process median. Zero-resolution samples still count."""
    samples = row["times_ns"]
    require(len(samples) == row["measured_scans"] and 1 <= len(samples) <= 100_000, "samples")
    require(all(type(t) is int and t >= 0 for t in samples), "duration")
    require(1 <= row["warmup_scans"] <= 100_000, "warmups")
    require(row["median_ns"] == median(samples) > 0, "sample median")
    require(row["compile_ns"] >= 0, "compile time")
    expected = 1 + len(samples) + row["warmup_scans"] if row["engine"] == "jni" else 0
    require(row["native_scans"] == expected, "native entry count")
    require(re.fullmatch("[0-9a-f]{64}", row["spans"]), "span digest")
    require(0 <= row["hits"] <= row["length"] <= case["bytes"], "replay")
    require(row["answer"] == row["hits" if case["model"] == "count" else "length"], "answer")
    target = case["expected"].get(row["engine"])
    good = target is None or target == row["answer"]
    require(row["status"] == ("ok" if good else "mismatch"), "artifact expectation")
    return row["median_ns"]


def load_stage(path, host, cases):
    """Require every block in the planned rotation and a consistent runner revision."""
    read = gzip.open if path.suffix == ".gz" else open
    groups = {(c["case"], *lane): [] for c in cases for lane in arms(c)}
    revision = None
    with read(path, "rt", encoding="utf-8") as stream:
        for b in range(N):
            order = list(cases)
            random.Random(27190 + b).shuffle(order)
            for case in order:
                sequence = arms(case)
                shift = (b // 2 + cases.index(case)) % len(sequence)
                sequence = sequence[shift:] + sequence[:shift]
                if b % 2:
                    sequence.reverse()
                for i, (engine, jdk) in enumerate(sequence):
                    group = groups[case["case"], engine, jdk]
                    if group and group[-1]["status"] in BAD:
                        continue
                    line = stream.readline()
                    require(line, "missing process in " + str(path))
                    row = json.loads(line)
                    if revision is None:
                        revision = row["commit"]
                        require(re.fullmatch("[0-9a-f]{40}", revision), "revision")
                    fixed = dict(host=host, engine=engine, jdk=jdk, order=i, block=b,
                                 route=case["jni"] if engine == "jni" else engine,
                                 smoke=False, warm_ms=WARM, measure_ms=MEASURE, commit=revision)
                    for field in ["case", "stage", "input_sha256", "pattern_sha256", "model", "bytes"]:
                        fixed[field] = case[field]
                    for k, v in fixed.items():
                        require(row[k] == v, "wrong " + k + " in " + str(path))
                    unsupported = engine == "java" and not case["supported"]
                    require((row["status"] == "unsupported") == unsupported, "unsupported lane")
                    if row["status"] in BAD:
                        require("times_ns" not in row, "unexpected failure samples")
                    else:
                        checked_time(row, case)
                    row.pop("times_ns", None)
                    group.append(row)
        require(not stream.readline(), "extra process in " + str(path))
    return groups, revision


def collapse(case, host, groups):
    results = []
    replay = set()
    for engine, jdk in arms(case):
        group = groups[(case["case"], engine, jdk)]
        last = group[-1]
        state = last["status"]
        data = dict(host=host, case=case["case"], model=case["model"], stage=case["stage"],
                    bytes=case["bytes"], engine=engine, jdk=jdk, route=last["route"],
                    status=state, blocks=0, median_us="", mb_s="", hits="")
        if state not in BAD:
            require(len(group) == N, "incomplete timing series")
            for k in ["hits", "answer", "length", "spans", "status"]:
                require(len({r[k] for r in group}) == 1, "inconsistent " + k)
            replay.add((last["hits"], last["spans"]))
            ns = median(r["median_ns"] for r in group)
            data.update(median_us=format(ns / 1000, ".6f"), mb_s=format(1000 * case["bytes"] / ns, ".6f"),
                        blocks=N, hits=last["hits"])
        results.append(data)
    comparable = len(replay) == 1 and all(r["status"] == "ok" for r in results)
    for result in results:
        yield dict(result, comparable="yes" if comparable else "no")


def report(paths, stages):
    specs = json.loads((HERE / "cases.json").read_bytes())["cases"]
    commits = set()
    seen = set()
    for folder in paths:
        host = folder.name
        require(host in ("apple", "linux") and host not in seen, "one folder per host")
        seen.add(host)
        for stage in stages:
            cases = [c for c in specs if c["stage"] == stage]
            path = folder / f"stage{stage}.jsonl"
            if not path.is_file():
                path = folder / (path.name + ".gz")
            groups, revision = load_stage(path, host, cases)
            commits.add(revision)
            require(len(commits) == 1, "mixed revisions")
            for case in cases:
                yield from collapse(case, host, groups)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", nargs="+", type=Path, help="apple and/or linux process directories")
    parser.add_argument("--stages", type=int, choices=range(1, 6), nargs="+", default=[1, 2, 3, 4])
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    require(len(set(args.stages)) == len(args.stages), "duplicate stage")
    rows = list(report(args.folders, args.stages))
    with args.out.open("x", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, HEADER, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
