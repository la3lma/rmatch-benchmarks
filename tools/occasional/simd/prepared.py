"""Paired ordinary and prepared JNI Sherlock space, with native RE2."""
import argparse
import os
import json
from pathlib import Path
import platform
import random
import subprocess

import paired
import sweep


def java(jdk, folder, mode, spec, count):
    jars = sorted(Path("jni").glob("*/build/*.jar"))
    dirs = sorted(Path("jni").glob("*/build"))
    cmd = [sweep.java(jdk), "-Xms512m", "-Xmx4g", "-XX:+UseG1GC",
           "--module-path", os.pathsep.join(["base.jar", *map(str, jars)]),
           "--add-modules", sweep.MODULES, "--enable-native-access=" + sweep.MODULES,
           "-Djava.library.path=" + os.pathsep.join(map(str, dirs)),
           "-cp", "prepared" if mode == "prepared-gap" else ".", "Measure", folder, mode,
           "3", str(count - 3), str(spec["hits"]), spec["spans"]]
    row = json.loads(subprocess.check_output(cmd, timeout=120))
    sweep.require(row["native_scans"] == count + 1, "native route changed")
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", choices=["bounded", "long12k"])
    parser.add_argument("--check", action="store_true", help="Run just one block")
    args = parser.parse_args()
    host = {("Darwin", "arm64"): "apple", ("Linux", "x86_64"): "linux"}[platform.system(), platform.machine()]
    blocks, scans = (40, 36) if args.study == "bounded" else (12, 12000)
    case = "sherlock-space"
    folder = Path("workdata") / case
    manifest = Path("workdata/index.json")
    sweep.require(sweep.digest(manifest) == "da93aae4786024efd35a7c4ef75ec933cac14ac0c428910e0d5b0e2921ea845a",
                  "Unexpected workload manifest")
    spec = json.loads(manifest.read_bytes())[case]
    data = sweep.check_input(folder, spec)
    sweep.require(not spec["self_overlap"], "unexpected overlap")
    exe = Path("native-re2").resolve()
    sweep.emit(dict(kind="environment", study=args.study, check=args.check, **sweep.describe(host),
                    started_utc=sweep.utc(), re2_version="2026-12-08", re2_sha256=sweep.digest(exe),
                    prepared_sha256=sweep.digest(Path("prepared/Measure.class"))))
    choices = [(arm, jdk) for arm in ("base", "region") for jdk in sweep.JDK] + [("re2", "native")]
    for block in range(1 if args.check else blocks):
        order = choices.copy()
        random.Random(f"{args.study}/{host}/{case}/{block//2}").shuffle(order)
        if block % 2:
            order.reverse()
        for position, (arm, jdk) in enumerate(order):
            mode = {"base": "filters", "region": "prepared-gap", "re2": "native"}[arm]
            started = sweep.utc()
            if arm == "re2":
                row = paired.native(exe, folder, data, spec, count=12 if args.study == "bounded" else scans)
            else:
                row = java(jdk, folder, mode, spec, scans)
            expected = 12 if arm == "re2" and args.study == "bounded" else scans
            sweep.require(all(row[k] == spec[k] for k in ("hits", "patterns", "spans"))
                          and row["units"] == spec["utf16"] and len(row["times_ns"]) == expected
                          and min(row["times_ns"]) > 0, "invalid replay")
            sweep.emit(dict(kind="measurement", workload=case, block=block, order=position,
                            started_utc=started, arm=arm, route=mode, runtime=jdk,
                            total_ns=row["registration_ns"] + sum(row["times_ns"]), **row))
    sweep.emit(dict(kind="complete", check=args.check, ended_utc=sweep.utc()))


if __name__ == "__main__":
    main()
