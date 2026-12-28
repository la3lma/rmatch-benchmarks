"""Reproduce the three-way managed reference schedule, once per host."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from resharp import build, fixtures, run

HERE = Path(__file__).resolve().parent
RE2J = "7b52c72156dd7f98b3237a5b35c1d34fba381b21048c89208913ad80a45dfbd7"
JDK = {"21": "21.0.13.1", "27": "27.0.1.1"}


def schedule(data, smoke):
    arms = (("re2j", "21"), ("re2j", "27"), ("resharp", "net"))
    for offset, name in enumerate(sorted(data)):
        blocks = 4 if name.startswith("wuthering-") else 12
        for block in range(1 if smoke else blocks):
            i = (offset + block) % 3
            order = arms[i:] + arms[:i]
            if (block // 3) % 2:
                order = order[::-1]
            for slot, (engine, version) in enumerate(order):
                yield name, block, slot, engine, version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "jar", "re2j", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--resharp", choices=[build.ENGINE], required=True)
    parser.add_argument("--runtime", choices=list(build.RUNTIMES), required=True)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    work = args.work.resolve()
    data = fixtures.verify(work / "workdata")
    runtime = build.runtime(work, args.runtime)
    binaries = build.binaries(work)
    if {**build.source_identity(), "binaries": binaries} != json.loads((work / "binaries.json").read_bytes()):
        raise ValueError("Changed adapters. Prepare again.")
    if build.digest(args.re2j) != RE2J:
        raise ValueError("Expected the pinned RE2/J 1.8 jar")
    homes = {v: Path(os.environ["JAVA" + v]) / "bin" for v in JDK}
    for v, home in homes.items():
        info = subprocess.check_output([home / "java", "-version"], stderr=subprocess.STDOUT).decode()
        if f'"{JDK[v]}"' not in info:
            raise ValueError(f"Require JDK {JDK[v]} in JAVA{v}")
    jobs = list(schedule(data, args.smoke))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp, args.out.open("x") as out:
        def emit(**event):
            print(json.dumps(event, allow_nan=False, separators=(",", ":")), file=out, flush=True)
        subprocess.run([homes["21"] / "javac", "--release", "21", "-proc:none", "-d", tmp,
                        "-cp", os.pathsep.join(map(str, [args.jar, args.re2j])),
                        HERE / "Measure.java", HERE / "Re2Lane.java"], check=True)
        emit(kind="meta", host=build.host(), schedule="managed-3", smoke=args.smoke,
             started_utc=run.utc(), processes=len(jobs), jdk=JDK, re2j="1.8", re2j_sha256=RE2J,
             rmatch_sha256=build.digest(args.jar), binaries=binaries, resharp=args.resharp,
             dotnet=args.runtime, index_sha256=fixtures.INDEX_SHA256, **run.provenance())
        for name, block, slot, engine, v in jobs:
            spec = data[name]
            started = run.utc()
            if engine == "resharp":
                folder, mode = run.route(name)
                row = run.invoke(runtime, folder, work, name, mode, spec, args.runtime)
            else:
                cmd = [homes[v] / "java", "-Duser.language=en", "-Duser.country=US", "-XX:+UseG1GC",
                       "--module-path", args.jar, "--add-modules", "no.rmz.rmatch",
                       "-Djava.library.path=empty-library-path", "-cp", tmp + os.pathsep + str(args.re2j),
                       "-Xms512m", "-Xmx4g", "-Doccasional.overlap=" + str(spec["self_overlap"]).lower(),
                       "Measure", work / "workdata" / name, "re2j", "3", "9", str(spec["hits"]), spec["spans"]]
                row = json.loads(subprocess.check_output(cmd, timeout=480))
                row["us"] = run.check(row, spec)
            emit(kind="trial", workload=name, block=block, slot=slot, engine=engine,
                 runtime=args.runtime if engine == "resharp" else JDK[v], started_utc=started, **row)
        emit(kind="complete", ended_utc=run.utc(), processes=len(jobs))


if __name__ == "__main__":
    main()
