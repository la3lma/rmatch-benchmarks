"""Replay Gitleaks content-rule detection with local dependencies and public inputs."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
import tomllib

CATALOG = "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf"
CORPUS = "7d43cc8dfd053b083b809bd7ce7d4a074f2fd24a6b7ec38908b3966f3324fa36"
PATTERNS = "a8fc2c16e14af94486bf1b9321326d6eb13cfd463f96046704425ebec0ee40ac"
RECORDS = "1ed9477fcb6abd7e28b8c691fb8346df98ac10319bb50d5d8c7e36d78c00ee49"
PAIRS = "f94300ff1e09e1398d98e0e7ba82379bc72bc3d8b273715046b5ec695fcab9f0"
BYTES = 7_132_152
CLASSES = {"ordinary": "JavaScan", "reusable": "IntoScan", "batch": "PairScan"}
NATIVE = {"re2-set": ("2026-12-08", None), "vectorscan": ("5.4.14", ""),
          "hs-avx2": ("5.4.2", "AVX2"), "hs-avx512": ("5.4.2", "AVX512VBMI")}
JVM = ["-Xms256m", "-Xmx1536m", "-Xss2m", "-XX:+UseG1GC"]


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def prepare(tmp, rules, corpus):
    raw = rules.read_bytes()
    require(sha256(raw).hexdigest() == CATALOG, "Expected the Gitleaks v8.30.1 TOML")
    entries = tomllib.loads(raw.decode("utf-8"))["rules"]
    content = [r for r in entries if r.get("regex")]
    require(len(entries) == 222 and len(content) == len({r["id"] for r in content}) == 221,
            "Unexpected rules or IDs")
    patterns = b"".join(r["regex"].encode("ascii") + b"\n" for r in content)
    require(sha256(patterns).hexdigest() == PATTERNS, "Wrong expression order or content")
    raw = corpus.read_bytes()
    require(sha256(raw).hexdigest() == CORPUS and raw.endswith(b"\n"), "Wrong Rust fixture")
    # Keep empty records, CR and all other ASCII characters. LF alone is the delimiter.
    records = b"".join(r + b"\n" for r in raw[:-1].split(b"\n") if r.isascii())
    require(sha256(records).hexdigest() == RECORDS and records.count(b"\n") == 239_738
            and len(records) - 239_738 == BYTES, "Unexpected filtered corpus")
    (tmp / "patterns.txt").write_bytes(patterns)
    (tmp / "records.txt").write_bytes(records)


def phases(row):
    setup, scans = row["setup_ns"], row["scans_ns"]
    times = dict(setup=setup, first=scans[0], first_job=setup + scans[0],
                 repeat=median(scans[1:3]), late=median(scans[3:12]), job12=setup + sum(scans[:12]))
    if len(scans) == 36:
        times["sustained"] = median(scans[24:36])
    return times


def trial(tmp, command, engine, passes, env, version, jdk):
    target = tmp / "pairs.bin"
    mode = "set" if engine == "re2-set" else "scan"
    output = subprocess.check_output(
        [*command, "patterns.txt", "records.txt", target.name, mode, str(passes)],
        cwd=tmp, env=env, text=True, timeout=300).splitlines()
    if engine in NATIVE and NATIVE[engine][1] is not None:
        info = re.fullmatch(r"Version: ([0-9.]+) Features: *(\w*) Mode: BLOCK", output.pop(0))
        require(info and info.groups() == NATIVE[engine], "Unexpected database version or CPU features")
    require(len(output) == 1, "Unexpected adapter output")
    row = json.loads(output[0])
    if engine in CLASSES:
        require(row["runtime"].split("+")[0] == jdk, "Wrong Java runtime")
    if engine == "re2-set":
        require(row["memory_budget"] == 1 << 30, "Unexpected RE2 memory budget")
    require(len(row["scans_ns"]) == passes and all(type(t) is int and t > 0
            for t in [row["setup_ns"], *row["scans_ns"]]), "Incomplete scan timings")
    require(row["hits"] == 14 and digest(target) == PAIRS, "Record and rule IDs differ")
    target.unlink()
    return dict(engine=engine, version=version, pairs_sha256=PAIRS, **row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--engine", choices=[*CLASSES, *NATIVE], required=True)
    parser.add_argument("--version", required=True, help="rmatch revision or native library version")
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--jdk", help="Exact Java runtime version without build suffix")
    parser.add_argument("--jar", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--processes", type=int, required=True)
    a = parser.parse_args()
    java = a.engine in CLASSES
    if a.processes < 1 or a.out.exists():
        parser.error("Use a positive process count and a new output directory")
    if java:
        if not (a.jar and a.java_home and a.jdk) or a.native:
            parser.error("Select --jar, --java-home and --jdk for Java")
        if not re.fullmatch("[0-9a-f]{40}", a.version):
            parser.error("Specify the full rmatch commit as --version")
    elif (a.jar or a.jdk or a.java_home or not a.native or a.version != NATIVE[a.engine][0]):
        parser.error("Select --native and the pinned --version for this build")
    os.umask(0o077)
    env = os.environ.copy()
    for key in ("RE2_MEMORY_BYTES", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
                "JAVA_OPTS", "CLASSPATH"):
        env.pop(key, None)
    with TemporaryDirectory() as d:
        tmp = Path(d)
        prepare(tmp, a.rules, a.corpus)
        if java:
            binary = a.jar.resolve(strict=True)
            jbin = a.java_home.resolve(strict=True) / "bin"
            module = ["--module-path", binary, "--add-modules", "no.rmz.rmatch"]
            source = Path(__file__).resolve().with_name(CLASSES[a.engine] + ".java")
            subprocess.run([jbin / "javac", "--release", "21", "-proc:none", *module, "-d", tmp, source],
                           check=True, cwd=tmp, env=env)
            cmd = [jbin / "java", *JVM, *module, "-cp", ".", CLASSES[a.engine]]
        else:
            binary = a.native.resolve(strict=True)
            cmd = [binary]
        passes = 36 if java else 12
        a.out.mkdir(parents=True, exist_ok=False)
        meta = dict(started_utc=datetime.now(timezone.utc).isoformat(), os=platform.system(),
                    arch=platform.machine(), engine=a.engine, version=a.version, binary_sha256=digest(binary),
                    processes=a.processes, passes=passes, gitleaks="8.30.1", rules_sha256=CATALOG,
                    corpus_sha256=CORPUS, patterns_sha256=PATTERNS, records_sha256=RECORDS,
                    jdk=a.jdk, launcher_sha256=digest(Path(__file__)))
        rows = []
        with (a.out / "raw.jsonl").open("x", encoding="utf-8") as stream:
            print(json.dumps(dict(kind="meta", **meta)), file=stream, flush=True)
            for i in range(a.processes):
                row = trial(tmp, cmd, a.engine, passes, env, a.version, a.jdk)
                print(json.dumps(dict(kind="trial", process=i + 1, **row)), file=stream, flush=True)
                rows.append(phases(row))
        times = {k: median(r[k] for r in rows) for k in rows[0]}
        summary = dict(**meta, record_bytes=BYTES, hits=14,
                       ms={k: v / 1e6 for k, v in times.items()},
                       mb_per_second={k: BYTES * 1000 / times[k] for k in
                                      ("first", "repeat", "late", "sustained") if k in times})
        (a.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
