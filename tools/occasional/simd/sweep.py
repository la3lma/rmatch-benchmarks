"""Fresh-process comparison of Java, opt-in JNI and native block scanners."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import random
import re
from statistics import median
import subprocess
import sys
import tempfile

ROUTES = {
    "sherlock-miss": "triples", "sherlock-dense": "triples",
    "sherlock-space": "filters", "sherlock-casing": "filters",
    "subtitles-zh": "wide", "rust-identifiers": "idents", "rust-structure": "struct",
    "rust-structure-full": "struct", "hdfs-fields": "runs-byte", "thunderbird-fields": "tuples-byte",
    "bgl-events": "direct", "hdfs-events": "direct", "thunderbird-events": "direct",
    "issue-keywords": "keywords", "slice-keywords": "keywords", "bgl-fields": "anchored",
}
DICTIONARIES = {"wuthering-1k", "wuthering-10k"}
CASES = sorted(set(ROUTES) | DICTIONARIES)
REFERENCES = {"linux": ["hs-avx2", "hs-avx512"], "apple": ["vectorscan"]}
FEATURES = {"hs-avx2": "AVX2", "hs-avx512": "AVX512VBMI", "vectorscan": ""}
JDK = ("21", "27")
MODULES = ",".join("no.rmz.rmatch.jni" + s for s in ("", ".wide", ".filters", ".events", ".tuples", ".bytes"))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def emit(item):
    print(json.dumps(item, separators=(",", ":"), allow_nan=False), flush=True)


def blocks(case):
    return 4 if case in DICTIONARIES else 12


def order(host, case, block):
    arms = [(e, v) for v in JDK for e in ("java", "jni") if e == "java" or case in ROUTES]
    arms.extend((e, "native") for e in REFERENCES[host])
    random.Random(512 + CASES.index(case)).shuffle(arms)
    # Rotate starts. Reverse alternate cycles for a more balanced predecessor mix.
    offset = block % len(arms)
    result = arms[offset:] + arms[:offset]
    return result[::-1] if block // len(arms) % 2 else result


def describe(host):
    if host == "apple":
        cpu = subprocess.check_output(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    else:
        cpu = next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                   if s.startswith("model name"))
    versions = {}
    for j in JDK:
        version = subprocess.check_output([java(j), "-version"], stderr=subprocess.STDOUT, text=True)
        require(f'version "{j}.' in version, "incorrect Java runtime")
        versions[j] = version.splitlines()[1]
    files = [Path("base.jar"), Path("workdata/index.json"), *map(Path, REFERENCES[host]),
             *Path(".").glob("Measure*.class"), *Path("jni").glob("*/build/*.jar"),
             *Path("jni").glob("*/build/*." + ("so" if host == "linux" else "dylib"))]
    return dict(host=host, cpu=cpu, arch=platform.machine(), system=platform.system(),
                os_release=platform.mac_ver()[0] or platform.release(), jvms=versions,
                sha256={str(p): digest(p) for p in sorted(files)}, driver_sha256=digest(__file__))


def java(version):
    return str(Path(os.environ["JAVA" + version]) / "bin/java")


def java_scan(folder, spec, version, route, export=None):
    jars = sorted(Path("jni").glob("*/build/*.jar"))
    dirs = sorted(Path("jni").glob("*/build"))
    libs = os.pathsep.join(map(str, dirs)) if route != "base" else "missing"
    cmd = [java(version), "-Xms512m", "-Xmx4g", "-XX:+UseG1GC",
           "--module-path", os.pathsep.join(["base.jar", *map(str, jars)]),
           "--add-modules", MODULES, "--enable-native-access=" + MODULES,
           "-Djava.library.path=" + libs, "-cp", ".", "Measure", str(folder), route]
    cmd.extend(["0", "1"] if export else ["3", "33"])
    cmd.extend([str(spec["hits"]), spec["spans"]])
    if export:
        cmd.append(str(export))
    result = json.loads(subprocess.check_output(cmd, timeout=120))
    require(result["spans"] == spec["spans"] and result["hits"] == spec["hits"]
            and result["patterns"] == spec["patterns"] and result["units"] == spec["utf16"],
            "Java replay mismatch")
    expected = 0 if route == "base" else len(result["times_ns"]) + 1
    require(result["native_scans"] == expected, "unintended native routing")
    return result


def check_input(folder, spec):
    require(spec["hs"], "case incompatible with block scanner")
    for name in ("corpus.bin", "patterns.hs", "patterns.tsv"):
        require(digest(folder / name) == spec["hashes"][name], f"input mismatch {folder}/{name}")
    data = (folder / "corpus.bin").read_bytes()
    require(len(data) == spec["bytes"], "byte count")
    return data


def endpoint_hash(events):
    return sha256(b"".join(b"%d:%d\n" % item for item in sorted(events))).hexdigest()


def oracle(folder, spec, data):
    # Trust Java endpoints only after verifying every start/end against the fixture digest.
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "spans"
        java_scan(folder, spec, "21", "base", path)
        require(digest(path) == spec["spans"], "invalid span oracle")
        pairs = [(int(i), int(end)) for i, _, end in
                 (line.split(b":") for line in path.read_bytes().splitlines())]
    if data.isascii():
        return endpoint_hash(pairs)
    offsets = {}
    utf16 = byte = 0
    for c in data.decode("utf-8"):
        utf16 += 1 + (ord(c) > 65535)
        byte += len(c.encode("utf-8"))
        offsets[utf16] = byte
    return endpoint_hash((i, offsets[end]) for i, end in pairs)


def parse_native(raw, engine, spec, expected):
    database, stats, *events = raw.splitlines()
    match = re.fullmatch(rb"Version: ([0-9.]+) Features: *(\w*) Mode: BLOCK", database)
    require(match and match[2].decode() == FEATURES[engine], f"unexpected database {database!r}")
    setup, patterns, size, *times = map(int, stats.split())
    require((patterns, size, len(events)) == (spec["patterns"], spec["bytes"], spec["hits"]),
            "native database or event count mismatch")
    replay = endpoint_hash(tuple(map(int, line.split())) for line in events)
    require(replay == expected, f"rule or end offset mismatch {replay} vs {expected}")
    return dict(engine_version=match[1].decode(), registration_ns=setup, times_ns=times,
                database=database.decode(), hits=len(events), patterns=patterns)


def timings(raw, native):
    times, setup = raw["times_ns"], raw["registration_ns"]
    require(len(times) == (12 if native else 36) and min(times) > 0 and setup > 0, "invalid phase times")
    return dict(setup_us=setup/1000, first_us=times[0]/1000, early_us=median(times[3:12])/1000,
                sum12_us=sum(times[:12])/1000, job12_us=(setup+sum(times[:12]))/1000,
                late_us=None if native else median(times[24:36])/1000)


def run(args):
    host = {("Darwin", "arm64"): "apple", ("Linux", "x86_64"): "linux"}[platform.system(), platform.machine()]
    meta = describe(host)
    index = json.loads(Path("workdata/index.json").read_bytes())
    emit(dict(kind="environment", run_id=args.run_id, started_utc=utc(), **meta))
    for case in args.cases or CASES:
        folder, spec = Path("workdata", case), index[case]
        expected = oracle(folder, spec, check_input(folder, spec))
        for block in range(1 if args.check else blocks(case)):
            print(utc(), case, block + 1, file=sys.stderr, flush=True)
            for position, (engine, version) in enumerate(order(host, case, block)):
                start = utc()
                if version == "native":
                    raw = subprocess.check_output(["./" + engine, str(folder), str(spec["hits"])], timeout=120)
                    result = parse_native(raw, engine, spec, expected)
                    route = "block"
                else:
                    route = ROUTES[case] if engine == "jni" else "base"
                    result = java_scan(folder, spec, version, route)
                    result.update(engine_version=meta["jvms"][version])
                emit(dict(kind="measurement", run_id=args.run_id, started_utc=start, host=host, cpu=meta["cpu"],
                          workload=case, engine=engine, runtime=version, route=route, block=block, order=position,
                          corpus_sha256=spec["hashes"]["corpus.bin"], patterns_sha256=spec["hashes"]["patterns.tsv"],
                          native_patterns_sha256=spec["hashes"]["patterns.hs"], bytes=spec["bytes"],
                          endpoints_sha256=expected, **result, **timings(result, version == "native")))
    emit(dict(kind="complete", run_id=args.run_id, host=host, finished_utc=utc(), check=args.check))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--cases", nargs="+", choices=CASES)
    parser.add_argument("--check", action="store_true", help="one block per workload for validation only")
    run(parser.parse_args())
