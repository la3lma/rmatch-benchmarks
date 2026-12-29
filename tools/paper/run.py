"""Run one independent stage of the RE# paper comparison in a prepared directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import statistics
import subprocess
from datetime import datetime, timezone

N = 6
WARM = 200
MEASURE = 400
PIN = "eb2e44e70b2719abd9b7aeafa899e1996a81636dc03c7b49298397307c1758ec"
DIGEST = lambda data: hashlib.sha256(data).hexdigest()
MACHINES = {("Darwin", "arm64"): "apple", ("Linux", "x86_64"): "linux"}


def now():
    return datetime.now(timezone.utc).isoformat()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def arms(case):
    result = [("resharp", ""), ("rust", "")]
    for version in ("21", "27"):
        result.append(("java", version))
        if case["jni"] != "java":
            result.append(("jni", version))
    return result


def command(engine, version, directory, warm, measure):
    args = [str(directory), str(warm), str(measure)]
    if engine == "rust":
        return ["./paper-rust", *args]
    if engine == "resharp":
        return [os.environ["DOTNET"], "exec", "--fx-version", "10.0.11", "net/Driver.dll", *args]
    modules = "base.jar:jni/events/build/rmatch-jni-events.jar:jni/wide/build/rmatch-jni-wide.jar"
    return [os.environ["JAVA" + version] + "/bin/java", "-Xms256m", "-Xmx3g", "-XX:+UseG1GC",
            "--module-path", modules, "--add-modules", "ALL-MODULE-PATH",
            "--enable-native-access=no.rmz.rmatch.jni.wide,no.rmz.rmatch.jni.events",
            "-Djava.library.path=jni/wide/build:jni/events/build", "-cp", "classes", "Paper", *args, engine]


def decode(data, raw, engine):
    # Translate only replayed boundaries. Never pay for offset conversion inside a scan.
    head, *lines = raw.splitlines()
    ok, entries, warm, setup, answer, samples = head.split(b"\t")
    samples = list(map(int, samples.split(b",")))
    require(ok == b"OK" and 0 < len(samples) <= 100000 and min(samples) >= 0, "samples")
    require(statistics.median(samples) > 0 and 0 < int(warm) <= 100000, "timer")
    expected = int(warm) + len(samples) + 1 if engine == "jni" else 0
    require(int(entries) == expected, "unexpected native route")
    spans = hashlib.sha256()
    units = data if engine == "rust" else data.decode().encode("utf-16-le")
    scale = 1 if engine == "rust" else 2
    prev = cursor = length = 0
    for line in lines:
        a, b = map(int, line.split(b"\t"))
        require(prev <= a < b and b * scale <= len(units), "invalid non-overlapping span")
        length += b - a
        if scale == 2:
            left = cursor + len(units[prev*2:a*2].decode("utf-16-le").encode())
            cursor = left + len(units[a*2:b*2].decode("utf-16-le").encode())
        else:
            left, cursor = a, b
        spans.update(f"{left}:{cursor}\n".encode("ascii"))
        prev = b
    return dict(hits=len(lines), spans=spans.hexdigest(), length=length, answer=int(answer),
                native_scans=int(entries), warmup_scans=int(warm), measured_scans=len(samples),
                compile_ns=int(setup), times_ns=samples, median_ns=statistics.median(samples))


def fixture(case):
    folder = Path("data") / case["case"]
    data = (folder / "input.txt").read_bytes()
    require(DIGEST(data) == case["input_sha256"] and len(data) == case["bytes"], "input identity")
    require(DIGEST((folder / "pattern.txt").read_bytes()) == case["pattern_sha256"], "regex identity")
    flags = [case["case"], case["model"], str(int(case["ignore_case"])), str(int(case["unicode"])), case["jni"]]
    require((folder / "case.txt").read_text().splitlines() == flags, "case flags")
    return folder, data


def run_one(case, engine, jdk, block, position, common, smoke):
    folder, data = fixture(case)
    result = dict(common, case=case["case"], model=case["model"], bytes=len(data), engine=engine,
                  jdk=jdk, route=case["jni"] if engine == "jni" else engine,
                  block=block, order=position, start=now(), input_sha256=case["input_sha256"],
                  pattern_sha256=case["pattern_sha256"])
    if engine == "java" and not case["supported"]:
        return dict(result, status="unsupported", end=now())
    args = command(engine, jdk, folder, 0 if smoke else WARM, 0 if smoke else MEASURE)
    try:
        proc = subprocess.run(args, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return dict(result, status="timeout", end=now())
    if proc.returncode:
        print(case["case"], engine, jdk, proc.stderr.decode(errors="replace")[:650], flush=True)
        return dict(result, status="error", exit_code=proc.returncode, end=now())
    value = decode(data, proc.stdout, engine)
    require(value["answer"] == value["hits" if case["model"] == "count" else "length"], "replay total")
    expected = case["expected"].get(engine)
    status = "ok" if expected is None or value["answer"] == expected else "mismatch"
    return dict(result, **value, status=status, end=now())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage", type=int, choices=range(1, 6))
    p.add_argument("output", type=Path)
    p.add_argument("--commit", required=True)
    p.add_argument("--smoke", action="store_true")
    args = p.parse_args()
    require(re.fullmatch("[0-9a-f]{40}", args.commit), "runner commit")
    require(DIGEST(Path("base.jar").read_bytes()) == PIN, "RC2 binary")
    require(DIGEST(Path("data/index.json").read_bytes()) in {
        DIGEST((json.dumps(json.loads(Path(__file__).with_name("cases.json").read_bytes())["cases"][:n],
                           indent=2) + "\n").encode()) for n in [27, 41]}, "case list")
    cases = [r for r in json.loads(Path("data/index.json").read_bytes()) if r["stage"] == args.stage]
    require(len(cases) == (10, 8, 3, 6, 14)[args.stage-1], "stage incomplete")
    common = dict(host=MACHINES[platform.system(), platform.machine()], stage=args.stage,
                  commit=args.commit, smoke=args.smoke, warm_ms=0 if args.smoke else WARM,
                  measure_ms=0 if args.smoke else MEASURE)
    failed = set()
    with args.output.open("x") as out:
        for b in range(1 if args.smoke else N):
            schedule = list(cases)
            random.Random(27190 + b).shuffle(schedule)
            for case in schedule:
                lanes = arms(case)
                offset = (b // 2 + cases.index(case)) % len(lanes)
                lanes = lanes[offset:] + lanes[:offset]
                if b % 2:
                    lanes.reverse()
                for index, (engine, jdk) in enumerate(lanes):
                    key = case["case"], engine, jdk
                    if key in failed:
                        continue
                    row = run_one(case, engine, jdk, b, index, common, args.smoke)
                    print(json.dumps(row, separators=(",", ":")), file=out, flush=True)
                    if row["status"] not in ("ok", "mismatch"):
                        failed.add(key)
                    print(row["end"], b, *key, row["status"], row.get("hits"), row.get("answer"),
                          row.get("spans", "")[:10], flush=True)


if __name__ == "__main__":
    main()
