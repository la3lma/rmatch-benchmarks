"""Run a resumable, one-worker benchmark. A failed correctness check has no score."""

import argparse
import csv
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import uuid

if __package__:
    from . import phases
else:
    import phases

HERE = Path(__file__).resolve().parent


def sha(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def read(file):
    return json.loads(file.read_text(encoding="utf-8"))


def save(file, value):
    with tempfile.NamedTemporaryFile(
        dir=file.parent, delete=False, mode="w", encoding="utf-8"
    ) as f:
        json.dump(value, f, indent=2, allow_nan=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, file)


def check_inputs(folder, spec):
    required = {"patterns.hs", "patterns.tsv", "corpus.bin"}
    if spec["family"] == "loghub":
        required.add("LICENSE")
    if not required.issubset(spec["hashes"]):
        raise ValueError(f"Missing input digest in {folder.name}")
    for name, digest in spec["hashes"].items():
        if Path(name).name != name or sha(folder / name) != digest:
            raise ValueError(f"Input mismatch for {folder.name} / {name}")
    if (folder / "corpus.bin").stat().st_size != spec["bytes"]:
        raise ValueError("Corpus size mismatch")


def execute(command, timeout):
    env = dict(os.environ)
    for name in ("JAVA_TOOL_OPTIONS", "JAVA_OPTS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"):
        env.pop(name, None)
    proc = subprocess.run(command, env=env, timeout=timeout, text=True, capture_output=True)
    if proc.returncode:
        raise ValueError(f"{Path(command[0]).name} exit {proc.returncode} {proc.stderr[-450:]}")
    return proc.stdout


def verify_java(metrics, spec, warmups, repeats, *, total=None):
    for field, expected in (
        ("patterns", spec["patterns"]),
        ("units", spec["utf16"]),
        ("spans", spec["spans"]),
        ("hits", spec["hits"]),
    ):
        if metrics[field] != expected:
            raise ValueError(f"Incorrect Java {field}")
    ns = metrics["times_ns"]
    expected_count = warmups + repeats if total is None else total
    if not isinstance(ns, list) or len(ns) != expected_count:
        raise ValueError("Incomplete Java timing")
    if not all(type(n) is int and n > 0 for n in ns):
        raise ValueError("Invalid Java timing")
    if total is not None:
        setup = metrics["registration_ns"]
        if type(setup) is not int or setup < 0:
            raise ValueError("Invalid Java registration timing")
    return statistics.median(ns[warmups : warmups + repeats]) / 1e6


def parse_hs(stdout, spec, warmups, repeats):
    def first(name):
        match = re.search(r"^" + re.escape(name) + r":\s+([\d,]+)", stdout, re.MULTILINE)
        if not match:
            raise ValueError(f"No {name} in hsbench output")
        return int(match[1].replace(",", ""))

    if "Mode: BLOCK" not in stdout:
        raise ValueError("Expected hsbench block mode")
    for label, key in (
        ("Matches per iteration", "hits"),
        ("Expression count", "patterns"),
        ("Corpus size", "bytes"),
    ):
        if first(label) != spec[key]:
            raise ValueError(f"Incorrect hsbench {label}")
    rows = re.findall(r"^T\s+(\d+)\s+Scan\s+(\d+):\s+([\d,.]+) Mbit/sec", stdout, re.MULTILINE)
    count = repeats + warmups
    if len(rows) != count or len({r[0] for r in rows}) != 1:
        raise ValueError("Expected all scans from one hsbench thread")
    indices = [int(r[1]) for r in rows]
    if indices != list(range(indices[0], indices[0] + count)):
        raise ValueError("Missing or repeated scan index")
    rates = [float(r[2].replace(",", "")) for r in rows]
    if not all(x > 0 and math.isfinite(x) for x in rates):
        raise ValueError("Invalid hsbench sample")
    return statistics.median(spec["bytes"] * 0.008 / rate for rate in rates[warmups:])


def interrupted_container(label):
    """After a client interruption, stop only the container this attempt started."""
    query = ["docker", "ps", "-aq", "--no-trunc", "--filter", "label=" + label]
    try:
        ids = execute(query, 30).split()
        if not ids:
            return
        if len(ids) != 1 or not re.fullmatch("[a-f0-9]{64}", ids[0]):
            raise RuntimeError("Unexpected Docker identity for " + label)
        # --rm normally removes it. Allow a race with natural completion.
        try:
            execute(["docker", "stop", "--time", "2", ids[0]], 20)
        except (ValueError, subprocess.TimeoutExpired):
            pass
        if execute(query, 30).strip():
            raise RuntimeError("Container still present after interruption " + label)
    except (ValueError, subprocess.TimeoutExpired, OSError) as exc:
        raise RuntimeError("Could not verify container cleanup for " + label) from exc


def native(args, folder, spec):
    # Only this case is visible inside the offline, read-only container.
    with tempfile.TemporaryDirectory(dir=args.out) as scratch:
        root = Path(scratch).resolve()
        for name in ("patterns.hs", "LICENSE"):
            if (folder / name).is_file():
                (root / name).write_bytes((folder / name).read_bytes())
        with sqlite3.connect(root / "corpus.db") as db:
            db.execute("CREATE TABLE chunk (id INTEGER PRIMARY KEY, stream_id INTEGER, data BLOB)")
            db.execute("INSERT INTO chunk VALUES(1, 1, ?)", ((folder / "corpus.bin").read_bytes(),))
            block = db.execute("SELECT data FROM chunk").fetchone()[0]
            if hashlib.sha256(block).hexdigest() != spec["hashes"]["corpus.bin"]:
                raise ValueError("hsbench payload differs")
        label = "rmatch.occasional.id=" + uuid.uuid4().hex
        command = [
            "docker",
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--label",
            "rmatch.task=occasional",
            "--label",
            label,
            "--cap-drop=ALL",
            "--read-only",
            "--security-opt=no-new-privileges",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--pids-limit=64",
            "--mount",
            f"type=bind,src={root},dst=/data,readonly",
            args.hs_image,
            "-N",
            "-n",
            str(args.warmups + args.repeats),
            "--per-scan",
            "-e",
            "/data/patterns.hs",
            "-c",
            "/data/corpus.db",
        ]
        try:
            raw = execute(command, args.timeout)
        except BaseException:
            interrupted_container(label)
            raise
    return {"stdout": raw, "command": command, "validation": "count"}


def timing(record, spec, settings):
    warm, repeats = settings["warmups"], settings["repeats"]
    if record["engine"] == "hs":
        return parse_hs(record["stdout"], spec, warm, repeats)
    total = settings["phase_scans"][record["case"]] if "phase_scans" in settings else None
    return verify_java(record["metrics"], spec, warm, repeats, total=total)


def run(args):
    cases = read(args.data / "index.json")
    names = sorted(args.select or args.phase_scans or cases)
    if not names or len(names) != len(set(names)):
        raise ValueError("Choose distinct nonempty cases")
    for name in names:
        if name not in cases or not re.fullmatch("[a-z0-9-]+", name):
            raise ValueError(f"Unknown case {name}")
        check_inputs(args.data / name, cases[name])
    args.out.mkdir(parents=True, exist_ok=True)
    engines = ["rmatch"]
    if args.re2j:
        engines.append("re2j")
    if args.hs_image:
        if os.getuid() == 0:
            raise ValueError("Run Docker as an ordinary account")
        image = execute(["docker", "image", "inspect", "--format", "{{.Id}}", args.hs_image], 30)
        args.hs_image = image.strip()
        if not re.fullmatch("sha256:[0-9a-f]{64}", args.hs_image):
            raise ValueError("Expected one local hsbench image")
        engines.append("hs")
    sources = [HERE / "Measure.java"]
    if args.re2j:
        sources.append(HERE / "Re2Lane.java")
    classes = args.out / "classes"
    classes.mkdir(exist_ok=True)
    jars = [str(args.jar)] + ([str(args.re2j)] if args.re2j else [])
    execute(
        [
            args.javac,
            "-proc:none",
            "--release",
            "21",
            "-d",
            str(classes),
            "-cp",
            os.pathsep.join(jars),
            *map(str, sources),
        ],
        90,
    )
    settings = dict(
        index=sha(args.data / "index.json"),
        runner=sha(Path(__file__)),
        java_sources={p.name: sha(p) for p in sources},
        host=platform.node(),
        platform=platform.platform(),
        cpus=os.cpu_count(),
        java=execute([args.java, "--version"], 30),
        compiler=execute([args.javac, "-version"], 30),
        rmatch=sha(args.jar),
        re2j=sha(args.re2j) if args.re2j else None,
        hs=args.hs_image,
        engines=engines,
        names=names,
        forks=args.forks,
        warmups=args.warmups,
        repeats=args.repeats,
        seed=args.seed,
        workers=1,
        re2j_max_rules=args.re2j_max_rules,
        jvm=["-Xms512m", "-Xmx4g", "-XX:+UseG1GC", "-Duser.language=en", "-Duser.country=US"],
    )
    if args.phase_scans:
        settings["phase_scans"] = args.phase_scans
        settings["phase_reporter"] = sha(HERE / "phases.py")
    header = args.out / "settings.json"
    if header.exists() and read(header) != settings:
        raise ValueError("Changed runtime, workload, JAR or protocol. Use a new results directory.")
    save(header, settings)
    settings_id = sha(header)
    records = args.out / "receipts"
    records.mkdir(exist_ok=True)
    excluded = []
    for name in names:
        if args.re2j and args.re2j_max_rules and cases[name]["patterns"] > args.re2j_max_rules:
            excluded.append(dict(case=name, engine="re2j", reason="rule limit"))
        if args.hs_image and not cases[name]["hs"]:
            excluded.append(dict(case=name, engine="hs", reason="incompatible count semantics"))
    save(args.out / "excluded.json", excluded)
    scores = {}
    measurements = {}
    failures = []
    for fork in range(args.forks):
        tasks = [
            (n, e)
            for n in names
            for e in engines
            if (e != "hs" or cases[n]["hs"])
            and (
                e != "re2j"
                or args.re2j_max_rules is None
                or cases[n]["patterns"] <= args.re2j_max_rules
            )
        ]
        random.Random(args.seed + fork).shuffle(tasks)
        for name, engine in tasks:
            spec = cases[name]
            folder = args.data / name
            receipt = records / f"{name}--{engine}-{fork}.json"
            identity = dict(case=name, engine=engine, fork=fork, settings=settings_id)
            try:
                if receipt.exists():
                    rec = read(receipt)
                    if any(rec[k] != v for k, v in identity.items()):
                        raise ValueError("Invalid receipt identity")
                    ms = timing(rec, spec, settings)
                else:
                    rec = dict(
                        **identity, utc=datetime.datetime.now(datetime.timezone.utc).isoformat()
                    )
                    if engine == "hs":
                        rec.update(native(args, folder, spec))
                    else:
                        total = args.phase_scans.get(name, args.warmups + args.repeats)
                        cmd = [
                            args.java,
                            *settings["jvm"],
                            "-Doccasional.overlap=" + str(spec["self_overlap"]).lower(),
                            "-cp",
                            os.pathsep.join([str(classes), *jars]),
                            "Measure",
                            str(folder),
                            engine,
                            str(args.warmups),
                            str(total - args.warmups),
                            str(spec["hits"]),
                            spec["spans"],
                        ]
                        raw = execute(cmd, args.timeout)
                        rec.update(command=cmd, metrics=json.loads(raw), validation="id-and-span")
                    ms = timing(rec, spec, settings)
                    save(receipt, rec)
                scores.setdefault((name, engine), []).append(ms)
                if args.phase_scans:
                    measurements.setdefault((name, engine), []).append(rec["metrics"])
                print(f"{name} {engine} {fork + 1}/{args.forks} {ms:.4f} ms", flush=True)
            except (ValueError, subprocess.TimeoutExpired, KeyError, TypeError, OSError) as exc:
                print(f"Rejected {name}/{engine}/{fork}: {exc}", file=sys.stderr, flush=True)
                failures.append(dict(**identity, error=str(exc)))
    save(args.out / "failures.json", failures)
    with (args.out / "summary.tmp").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            "family case engine validation bytes patterns events forks median_ms min_ms max_ms Mbit_s".split()
        )
        for (name, engine), samples in sorted(scores.items()):
            if len(samples) != args.forks:
                continue
            spec = cases[name]
            ms = statistics.median(samples)
            writer.writerow(
                [
                    spec["family"],
                    name,
                    engine,
                    "count" if engine == "hs" else "id-and-span",
                    spec["bytes"],
                    spec["patterns"],
                    spec["hits"],
                    len(samples),
                    ms,
                    min(samples),
                    max(samples),
                    spec["bytes"] * 0.008 / ms,
                ]
            )
    (args.out / "summary.tmp").replace(args.out / "summary.csv")
    if args.phase_scans:
        phases.write(args.out, settings, measurements)
    if failures:
        raise SystemExit(f"{len(failures)} failed measurements. See failures.json.")


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for option in ("data", "out", "jar"):
        p.add_argument("--" + option, type=Path, required=True)
    p.add_argument("--re2j", type=Path, help="Optional RE2/J JAR")
    p.add_argument(
        "--re2j-max-rules",
        type=int,
        help="Explicitly limit one-pass-per-pattern RE2/J to small dictionaries",
    )
    p.add_argument("--hs-image", help="Optional installed hsbench Docker image")
    p.add_argument("--java", default="java")
    p.add_argument("--javac", default="javac")
    p.add_argument("--select", nargs="+")
    p.add_argument("--forks", type=int, default=3)
    p.add_argument("--repeats", type=int, help="Survey scans after warmup (default 9)")
    p.add_argument("--warmups", type=int, help="Survey warmup scans (default 3)")
    p.add_argument(
        "--phases",
        action="store_true",
        help="Java startup through sustained scans (default preset: subtitles-zh, sherlock-miss)",
    )
    p.add_argument(
        "--phase-scans",
        type=int,
        help="Total scans per JVM for --phases --select CASE... (minimum 144)",
    )
    p.add_argument("--timeout", type=int, default=600, help="Seconds per process")
    p.add_argument("--seed", type=int, default=20261223)
    args = p.parse_args(argv)
    if args.phases:
        if args.hs_image or args.warmups is not None or args.repeats is not None:
            p.error("--phases uses Java only and fixes the survey window to scans 4–12")
        try:
            args.phase_scans = phases.plan(args.select, args.phase_scans)
        except ValueError as exc:
            p.error(str(exc))
    elif args.phase_scans is not None:
        p.error("--phase-scans requires --phases")
    else:
        args.phase_scans = {}
    if args.warmups is None:
        args.warmups = 3
    if args.repeats is None:
        args.repeats = 9
    if args.re2j_max_rules is not None and (not args.re2j or args.re2j_max_rules < 1):
        p.error("--re2j-max-rules needs --re2j and a positive bound")
    if min(args.warmups, args.repeats, args.forks, args.timeout) <= 0:
        p.error("Warmups, repeats, forks and timeout must all be positive")
    return args


if __name__ == "__main__":
    os.umask(0o077)
    run(parse_args())
