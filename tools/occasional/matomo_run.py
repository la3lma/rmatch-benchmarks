"""Run the manual Matomo workloads, scoring only complete, verified cells."""

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess

if __package__:
    from . import matomo_prepare
else:
    import matomo_prepare


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temp.replace(path)


def validate(row, size, records, scans, engine):
    if not isinstance(row, dict):
        raise ValueError("Expected a JSON object")
    if row.get("patterns") != size or row.get("records") != records:
        raise ValueError("Wrong number of rules or records")
    if type(row.get("hits")) is not int or not 0 <= row["hits"] <= size * records:
        raise ValueError("Invalid number of record-rule pairs")
    if not re.fullmatch("[0-9a-f]{64}", str(row.get("ids"))):
        raise ValueError("Invalid rule ID digest")
    times = row.get("times_ns")
    if not isinstance(times, list) or len(times) != scans:
        raise ValueError("Incomplete scan series")
    if any(type(t) is not int or t <= 0 for t in [row.get("registration_ns"), *times]):
        raise ValueError("Invalid timing")
    if engine == "resharp":
        if row.get("batches") != (size + 127) // 128:
            raise ValueError("Incorrect RE# batch count")
    elif type(row.get("heap_bytes")) is not int or row["heap_bytes"] <= 0:
        raise ValueError("Missing Java heap measurement")
    return row["hits"], row["ids"]


def launch(args, classes, size, engine, env):
    params = [args.data, str(size), str(args.records), str(args.scans)]
    if engine == "resharp":
        command = [args.dotnet, "exec", "--roll-forward", "Disable", "--fx-version",
                   args.runtime, args.resharp, *params]
    else:
        jar = args.baseline if engine == "baseline" else args.rmatch
        cp = os.pathsep.join(map(str, [classes, jar, args.re2j]))
        command = [
            args.java, f"-Xmx{args.heap_mib}m", "-XX:+UseG1GC", "-cp", cp,
            "Matomo", *params, "re2j" if engine == "re2j" else "rmatch",
        ]
    proc = subprocess.run(command, env=env, timeout=args.timeout, text=True, capture_output=True)
    if proc.returncode:
        # Keep failures separate from measurements. Never interpret partial output as a score.
        raise ValueError(f"Exit {proc.returncode}: {proc.stderr[:1000]}")
    lines = proc.stdout.strip().splitlines()
    if not lines:
        raise ValueError("Missing result")
    return json.loads(lines[-1])


def compare(rows, engines, size, records, scans, forks):
    """An invalid or inconsistent reference makes this size unscorable for everyone."""
    summary = []
    errors = {}
    oracle = None
    for engine in engines:
        try:
            samples = [rows[engine, i] for i in range(forks)]
            for sample in samples:
                if "failure" in sample:
                    raise ValueError(sample["failure"])
            metrics = [sample["metrics"] for sample in samples]
            identities = {validate(m, size, records, scans, engine) for m in metrics}
            if len(identities) != 1:
                raise ValueError("Rule IDs differ across forks")
            identity = identities.pop()
            if engine == "re2j":
                oracle = identity
            elif oracle is None:
                raise ValueError("Missing valid RE2/J reference")
            elif oracle != identity:
                raise ValueError("Record-rule IDs differ from RE2/J")
        except ValueError as exc:
            errors[engine] = str(exc)
            continue
        setup = statistics.median(m["registration_ns"] for m in metrics)
        first = statistics.median(m["times_ns"][0] for m in metrics)
        later = statistics.median(statistics.median(m["times_ns"][1:]) for m in metrics) if scans > 1 else None
        batches = metrics[0].get("batches", 1)
        mode = "partitioned" if batches > 1 else "resident"
        heap = "" if engine == "resharp" else statistics.median(m["heap_bytes"] for m in metrics)
        summary.append([size, records, engine, mode, batches, forks, scans, *identity,
                        setup / 1e6, first / 1e6, later / 1e6 if later else "", heap])
    return summary, errors


def run(args):
    manifest = matomo_prepare.verify(args.data)
    if len(set(args.sizes)) != len(args.sizes) or not set(args.sizes) <= set(manifest["sizes"]):
        raise ValueError(f"Use distinct sizes from {manifest['sizes']}")
    if not 1 <= args.records <= manifest["records"]:
        raise ValueError(f"Choose between 1 and {manifest['records']} records")
    if min(args.scans, args.forks, args.timeout, args.heap_mib) < 1:
        raise ValueError("Scan count, forks, timeout and heap limit must be positive")

    engines = ["re2j", "rmatch"]
    if args.baseline:
        engines.append("baseline")
    if args.resharp:
        if __package__:
            from .resharp import build
        else:
            from resharp import build
        if args.runtime not in build.RUNTIMES or args.resharp_version != build.ENGINE:
            raise ValueError("Supply --runtime and --resharp-version explicitly using the pinned versions")
        for name, expected in build.ASSEMBLIES.items():
            if sha(args.resharp.parent / name) != expected:
                raise ValueError(f"Different RE# dependency: {name}")
        engines.append("resharp")
    elif args.runtime or args.resharp_version:
        raise ValueError("The version flags require --resharp")
    binaries = {e: sha(getattr(args, e)) for e in engines}
    args.out.mkdir(parents=True, exist_ok=False)
    receipts = args.out / "receipts"
    receipts.mkdir()
    env = os.environ.copy()
    for key in ("JAVA_TOOL_OPTIONS", "JAVA_OPTS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"):
        env.pop(key, None)
    env.update(DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_GCHeapHardLimit=hex(args.heap_mib << 20))

    classes = args.classes or args.out / "classes"
    if not args.classes:
        classes.mkdir()
        cp = os.pathsep.join(map(str, [args.rmatch, args.re2j]))
        subprocess.run([args.javac, "--release", "21", "-proc:none", "-cp", cp, "-d",
                        classes, Path(__file__).with_name("Matomo.java")],
                       check=True, timeout=args.timeout, env=env)
    binaries["driver"] = sha(classes / "Matomo.class")
    save(args.out / "settings.json", {
        "platform": platform.system(), "machine": platform.machine(), "fixture": manifest,
        "binary_sha256": binaries, "arguments": {key: str(v) if isinstance(v, Path) else v
                                                 for key, v in vars(args).items()},
    })

    failures = {}
    with (args.out / "summary.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow("patterns records engine mode batches forks scans hits ids registration_ms "
                        "first_ms subsequent_ms heap_bytes".split())
        for size in args.sizes:
            rows = {}
            for i in range(args.forks):
                rotation = i % len(engines)
                for engine in engines[rotation:] + engines[:rotation]:
                    print(f"{size} rules, {engine}, fork {i + 1}/{args.forks}", flush=True)
                    row = {"size": size, "engine": engine, "fork": i}
                    try:
                        metrics = launch(args, classes, size, engine, env)
                        validate(metrics, size, args.records, args.scans, engine)
                        row["metrics"] = metrics
                    except subprocess.TimeoutExpired:
                        row["failure"] = f"Timeout after {args.timeout} seconds"
                    except (ValueError, OSError) as exc:
                        row["failure"] = str(exc)
                    rows[engine, i] = row
                    save(receipts / f"{size}-{engine}-{i}.json", row)
            matomo_prepare.verify(args.data)
            summary, errors = compare(rows, engines, size, args.records, args.scans, args.forks)
            if errors:
                failures[size] = errors
            save(args.out / "failures.json", failures)
            writer.writerows(summary)
            file.flush()
    return int(bool(failures))


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("data", "out", "rmatch", "re2j"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--resharp", type=Path, help="Path to MatomoResharp.dll")
    p.add_argument("--dotnet", default="dotnet")
    p.add_argument("--runtime", help="Exact .NET version, required with --resharp")
    p.add_argument("--resharp-version", help="Exact RE# version, required with --resharp")
    p.add_argument("--java", default="java")
    p.add_argument("--javac", default="javac")
    p.add_argument("--classes", type=Path, help="Use a precompiled Matomo.class directory")
    p.add_argument("--sizes", nargs="+", type=int, default=[100, 1000, 5000, 10000])
    p.add_argument("--records", type=int, default=793, help="Prefix of records in benchmark file order")
    p.add_argument("--scans", type=int, default=3)
    p.add_argument("--forks", type=int, default=1)
    p.add_argument("--timeout", type=int, default=600, help="Seconds per process")
    p.add_argument("--heap-mib", type=int, default=1536)
    return p


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(run(parser().parse_args()))
