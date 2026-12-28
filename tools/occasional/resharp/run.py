"""Run and check the 18-case RE# reference lane without Java or the native tools."""
import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
from statistics import median
import subprocess
import time

if __package__:
    from . import build, fixtures
else:
    import build
    import fixtures

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HISTORICAL = "resharp-18-v2"
SCHEDULE = "resharp-18-v3"
CASING = ("single", "union")
SCANS = 12
METRICS = ("patterns", "hits", "spans", "units", "registration_ns", "times_ns")
COLUMNS = ("host", "workload", "engine", "resharp_version", "dotnet_version", "reference_us", "processes", "reference_date")


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def reference():
    path = HERE / "cases.json"
    if build.digest(path) != fixtures.INDEX_SHA256:
        raise ValueError("Changed reference manifest")
    return json.loads(path.read_bytes())


def route(name, casing="single"):
    if casing not in CASING:
        raise ValueError("Unknown sherlock-casing strategy")
    if name == "sherlock-casing":
        return "driver", casing
    if name.startswith("wuthering-"):
        return "group", "batchfast"
    if name == "rust-structure-full":
        return "overlap", "single"
    return "driver", "single"


def schedule(smoke, versions, casing="single"):
    if (not versions or any(v not in build.RUNTIMES for v in versions)
            or len(versions) != len(set(versions))):
        raise ValueError("Expected different pinned runtime versions")
    for offset, name in enumerate(fixtures.CASES):
        blocks = 4 if name.startswith("wuthering-") else 12
        for block in range(1 if smoke else blocks):
            # Adjacent blocks reverse the same rotation within the same workload.
            i = (offset + block // 2) % len(versions)
            rotation = versions[i:] + versions[:i]
            for version in (rotation[::-1] if block % 2 else rotation):
                yield name, block, *route(name, casing), version


def check(row, spec):
    for field, expected in (("patterns", spec["patterns"]), ("units", spec["utf16"]),
                            ("hits", spec["hits"]), ("spans", spec["spans"])):
        if row[field] != expected or type(row[field]) is not type(expected):
            raise ValueError(f"Unexpected {field}")
    times = row["times_ns"]
    if not isinstance(times, list) or len(times) != SCANS or any(
            type(t) is not int or t <= 0 for t in [row["registration_ns"], *times]):
        raise ValueError("Incomplete or invalid timings")
    return median(times[3:]) / 1000


def provenance():
    # git archive expands these fields for a clean source transfer without credentials.
    revision = (HERE / "revision.txt").read_text().strip()
    if revision.startswith("$Format"):
        def git(*args):
            return subprocess.check_output(["git", "-C", ROOT, *args], text=True).strip()
        revision = git("log", "-1", "--format=%H %s")
        dirty = bool(git("status", "--porcelain", "--", "tools/occasional"))
    else:
        dirty = False
    sha, summary = revision.split(" ", 1)
    return {"suite_commit": sha, "summary": summary, "dirty": dirty}


def invoke(cmd, folder, work, name, mode, spec, version):
    args = [cmd, "exec", "--roll-forward", "Disable", "--fx-version", version, work / "bench" / folder / "Driver.dll",
            work / "workdata" / name, mode, str(SCANS)]
    result = subprocess.run(args, stdout=subprocess.PIPE, check=True, timeout=480)
    row = json.loads(result.stdout)
    return {**{key: row[key] for key in METRICS}, "us": check(row, spec)}


def run(work, out, smoke, versions, casing):
    reference()
    specs = fixtures.verify(work / "workdata")
    commands = {v: build.runtime(work, v) for v in versions}
    binaries = build.binaries(work)
    if {**build.source_identity(), "binaries": binaries} != json.loads((work / "binaries.json").read_bytes()):
        raise ValueError("Changed adapter files. Prepare again.")
    jobs = list(schedule(smoke, versions, casing))
    machine = build.host()
    print(f"{SCHEDULE} sherlock-casing={casing}", flush=True)
    head = dict(kind="meta", schedule=SCHEDULE, casing=casing, smoke=smoke, processes=len(jobs),
                host=machine, os=platform.release(), arch=platform.machine(), started_utc=utc(),
                sdk=build.SDK, runtimes=versions, engine="resharp", resharp_version=build.ENGINE,
                index_sha256=fixtures.INDEX_SHA256, binaries=binaries, **provenance())
    out.mkdir(parents=True, exist_ok=False)
    with (out / "raw.jsonl").open("x", encoding="utf-8") as stream:
        def emit(record):
            print(json.dumps(record, separators=(",", ":"), allow_nan=False), file=stream, flush=True)
        emit(head)
        for name, block, folder, mode, version in jobs:
            if block == 0:
                print(utc(), machine, name, folder, mode, "RE#", build.ENGINE, ".NET", version, flush=True)
            start = utc()
            before = time.monotonic_ns()
            row = invoke(commands[version], folder, work, name, mode, specs[name], version)
            emit(dict(kind="trial", workload=name, block=block, driver=folder, mode=mode,
                      engine="resharp", resharp_version=build.ENGINE, dotnet_version=version,
                      started_utc=start,
                      elapsed_ns=time.monotonic_ns() - before, **row))
        emit(dict(kind="complete", host=machine, ended_utc=utc(), processes=len(jobs)))
    save_summary(out)


def recorded_casing(head):
    # v2 had a single fixed route and no selector. Never infer a v3 choice.
    if head["schedule"] == HISTORICAL and "casing" not in head:
        return "single"
    if head["schedule"] == SCHEDULE and head.get("casing") in CASING:
        return head["casing"]
    raise ValueError("Wrong schedule or missing sherlock-casing strategy")


def reduce_records(records, specs):
    head, *trials, end = records
    smoke = head["smoke"]
    if type(smoke) is not bool or head["kind"] != "meta":
        raise ValueError("Wrong schedule")
    versions = head["runtimes"]
    casing = recorded_casing(head)
    jobs = list(schedule(smoke, versions, casing))
    if (head["host"] not in ("apple", "linux") or head["index_sha256"] != fixtures.INDEX_SHA256
            or head["engine"] != "resharp" or head["resharp_version"] != build.ENGINE
            or head["sdk"] != build.SDK
            or any(head["binaries"].get(k) != v for k, v in build.ASSEMBLIES.items())):
        raise ValueError("Unexpected platform, fixture or dependency")
    if (end["kind"] != "complete" or end["host"] != head["host"]
            or not (len(trials) == len(jobs) == head["processes"] == end["processes"])):
        raise ValueError("Incomplete run")
    artifacts = {f"{name}/{path.stem}{suffix}" for name, path in build.PROJECTS.items()
                 for suffix in (".dll", ".runtimeconfig.json", ".deps.json")}
    if (not re.fullmatch("[0-9a-f]{40}", head.get("suite_commit", ""))
            or not head.get("summary") or type(head.get("dirty")) is not bool
            or set(head["binaries"]) != artifacts | set(build.ASSEMBLIES)
            or not all(re.fullmatch("[0-9a-f]{64}", sha) for sha in head["binaries"].values())):
        raise ValueError("Incomplete source or assembly identity")
    samples = {}
    for row, job in zip(trials, jobs, strict=True):
        name = row["workload"]
        if (name, row["block"], row["driver"], row["mode"], row["dotnet_version"]) != job or (
                row["kind"], row["engine"], row["resharp_version"]) != ("trial", "resharp", build.ENGINE):
            raise ValueError("Wrong workload order, driver or mode")
        us = check(row, specs[name])
        if row["us"] != us or row["elapsed_ns"] < sum(row["times_ns"]) + row["registration_ns"]:
            raise ValueError("Inconsistent recorded time")
        samples.setdefault((name, row["dotnet_version"]), []).append(us)
    day = datetime.fromisoformat(head["started_utc"]).date().isoformat()
    suffix = () if head["schedule"] == HISTORICAL else (casing,)
    return [(head["host"], name, "resharp", build.ENGINE, version, median(times), len(times), day, *suffix)
            for (name, version), times in sorted(samples.items())]


def save_summary(out, verify_only=False):
    with (out / "raw.jsonl").open(encoding="utf-8") as stream:
        records = list(map(json.loads, stream))
    rows = reduce_records(records, reference())
    columns = COLUMNS if records[0]["schedule"] == HISTORICAL else (*COLUMNS, "casing")
    # A smoke run cannot accidentally replace a full reference table.
    dest = out / ("smoke.csv" if records[0]["smoke"] else "refs.csv")
    if verify_only:
        with dest.open(newline="", encoding="utf-8") as stream:
            if list(csv.reader(stream)) != [list(columns), *[list(map(str, row)) for row in rows]]:
                raise ValueError("Summary differs from verified records")
    else:
        with dest.open("x", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(columns)
            writer.writerows(rows)
    print(f"Verified {len(rows)} workload/runtime combinations, {len(records)-2} processes, "
          f"sherlock-casing={recorded_casing(records[0])}, {dest}")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    setup = sub.add_parser("prepare", help="Restore locked dependencies, build and provision inputs")
    setup.add_argument("--fetch", action="store_true", help="Download missing public fixture sources")
    setup.add_argument("--install-sdk", action="store_true", help="Install verified SDK in a new work/sdk")
    bench = sub.add_parser("run", help="Run the standalone reference lane offline")
    bench.add_argument("--casing", choices=CASING, default="single",
                       help="Strategy for sherlock-casing only (default: single, the historical reference)")
    bench.add_argument("--smoke", action="store_true", help="Run just one fresh process per workload")
    verify = sub.add_parser("verify", help="Recompute and check saved results offline using Python alone")
    for command in (setup, bench):
        command.add_argument("--resharp", required=True, choices=[build.ENGINE])
        command.add_argument("--runtime", action="append", required=True, choices=tuple(build.RUNTIMES),
                             help="Exact .NET version. Repeat for a paired comparison")
        command.add_argument("--work", type=Path, default=ROOT / "work/resharp")
    for command in (bench, verify):
        command.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if args.action != "verify" and len(set(args.runtime)) != len(args.runtime):
        parser.error("Do not repeat the same .NET version")
    if args.action == "verify":
        save_summary(args.out, verify_only=True)
    elif args.action == "prepare":
        work = args.work.resolve()
        work.mkdir(parents=True, exist_ok=True)
        if args.install_sdk:
            build.install(work)
        fixtures.provision(work / "workdata", cache=work / "sources", fetch=args.fetch)
        build.build(work)
        for version in args.runtime:
            build.runtime(work, version, fetch=True)
    else:
        run(args.work.resolve(), args.out, args.smoke, args.runtime, args.casing)


if __name__ == "__main__":
    main()
