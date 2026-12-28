"""Extend the 18-workload native sweep with one interleaved RE2 worker per block."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess as sp
import sys

import sweep


def native(executable, folder, data, spec, count=12):
    args = [executable, folder, str(count), str(int(spec.get("self_overlap", False))), str(spec["hits"])]
    header, *events = sp.check_output(args, timeout=240).splitlines()
    result = json.loads(header)
    spans = [tuple(map(int, line.split(b":"))) for line in events]
    # RE2 returns UTF-8 byte positions. Translate only in the untimed replay.
    offsets = {}
    last = units = 0
    for pos in sorted({x for _, a, b in spans for x in (a, b)}):
        sweep.require(last <= pos <= len(data), "invalid RE2 offset")
        units += len(data[last:pos].decode().encode("utf-16le")) // 2
        offsets[pos] = units
        last = pos
    replay = sorted(f"{i}:{offsets[a]}:{offsets[b]}\n" for i, a, b in spans)
    result["spans"] = hashlib.sha256("".join(replay).encode()).hexdigest()
    sweep.require(result["hits"] == len(spans) == spec["hits"] and result["spans"] == spec["spans"]
                  and result["patterns"] == spec["patterns"] and result["units"] == spec["utf16"], "RE2 mismatch")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--cases", nargs="+", choices=sweep.CASES)
    parser.add_argument("--check", action="store_true", help="One block per workload, validation only")
    args = parser.parse_args()
    host = {("Darwin", "arm64"): "apple", ("Linux", "x86_64"): "linux"}[platform.system(), platform.machine()]
    exe = Path("native-re2").resolve()
    metadata = sweep.describe(host)
    manifest = Path("workdata/index.json")
    sweep.require(sweep.digest(manifest) == "da93aae4786024efd35a7c4ef75ec933cac14ac0c428910e0d5b0e2921ea845a",
                  "Unexpected workload manifest")
    index = json.loads(manifest.read_bytes())
    sweep.emit(dict(kind="environment", run_id=args.run_id, started_utc=sweep.utc(), **metadata,
                    re2_version="2026-12-08", re2_sha256=sweep.digest(exe), wrapper_sha256=sweep.digest(__file__)))
    for case in args.cases or sweep.CASES:
        folder, spec = Path("workdata", case), index[case]
        data = sweep.check_input(folder, spec)
        expected = sweep.oracle(folder, spec, data)
        for block in range(1 if args.check else sweep.blocks(case)):
            print(sweep.utc(), case, block + 1, file=sys.stderr, flush=True)
            order = sweep.order(host, case, block)
            slot = (sweep.CASES.index(case) + block) % (len(order) + 1)
            order.insert(slot, ("re2", "native"))
            for position, (engine, version) in enumerate(order):
                started = sweep.utc()
                if engine == "re2":
                    result = native(exe, folder, data, spec)
                    result["engine_version"] = "2026-12-08"
                    route = "overlap" if spec["self_overlap"] else "nonoverlap"
                elif version == "native":
                    output = sp.check_output(["./" + engine, str(folder), str(spec["hits"])], timeout=120)
                    result = sweep.parse_native(output, engine, spec, expected)
                    sweep.require(result["engine_version"] == ("5.4.14" if host == "apple" else "5.4.2"),
                                  "Unexpected block scanner version")
                    route = "block"
                else:
                    route = sweep.ROUTES[case] if engine == "jni" else "base"
                    result = sweep.java_scan(folder, spec, version, route)
                    result["engine_version"] = metadata["jvms"][version]
                sweep.emit(dict(kind="measurement", run_id=args.run_id, started_utc=started, host=host,
                                workload=case, block=block, order=position, route=route, engine=engine,
                                runtime=version, **result, **sweep.timings(result, version == "native")))
    sweep.emit(dict(kind="complete", run_id=args.run_id, host=host, finished_utc=sweep.utc(), check=args.check))


if __name__ == "__main__":
    main()
