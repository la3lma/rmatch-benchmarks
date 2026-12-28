"""Compare pinned runtimes within a verified, interleaved RE# run."""
import argparse
import csv
import json
from pathlib import Path
from statistics import median

if __package__:
    from . import run
else:
    import run


def phases(row):
    scans = row["times_ns"]
    return {
        "registration": row["registration_ns"],
        "first": scans[0],
        "scans_4_12": median(scans[3:]),
        "registration_and_12": row["registration_ns"] + sum(scans),
    }


def compare(records, baseline):
    run.reduce_records(records, run.reference())
    head = records[0]
    casing = run.recorded_casing(head)
    if head["smoke"] or baseline not in head["runtimes"] or len(head["runtimes"]) < 2:
        raise ValueError("Need a full run containing the baseline and at least one other version")
    buckets = {}
    for trial in records[1:-1]:
        key = (trial["workload"], trial["dotnet_version"])
        buckets.setdefault(key, []).append(phases(trial))
    for (name, version), values in sorted(buckets.items()):
        if version == baseline:
            continue
        parent = buckets[name, baseline]
        for phase in parent[0]:
            before = [row[phase] for row in parent]
            after = [row[phase] for row in values]
            change = [100 * (b / a - 1) for a, b in zip(before, after, strict=True)]
            yield dict(host=head["host"], workload=name, phase=phase, casing=casing,
                       resharp_version=head["resharp_version"], baseline_dotnet=baseline,
                       candidate_dotnet=version, blocks=len(change),
                       baseline_us=median(before) / 1000, candidate_us=median(after) / 1000,
                       paired_delta_pct=round(median(change), 6),
                       candidate_faster=sum(x < 0 for x in change), ties=change.count(0))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, choices=tuple(run.build.RUNTIMES))
    parser.add_argument("--out", type=Path, required=True, help="New CSV file")
    parser.add_argument("runs", type=Path, nargs="+", help="Completed result directories")
    args = parser.parse_args()
    rows = []
    for folder in args.runs:
        run.save_summary(folder, verify_only=True)
        with (folder / "raw.jsonl").open(encoding="utf-8") as stream:
            rows.extend(compare(list(map(json.loads, stream)), args.baseline))
    keys = {(r["host"], r["workload"], r["phase"], r["candidate_dotnet"]) for r in rows}
    if len(keys) != len(rows):
        parser.error("Duplicate comparisons on one host. Analyze separate campaigns separately.")
    with args.out.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
