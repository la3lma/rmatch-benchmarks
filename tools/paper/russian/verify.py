"""Verify the three Russian subtitle cases without changing the paper scores."""
import argparse
from contextlib import chdir
import json
import os
from pathlib import Path
import subprocess
import sys

PAPER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PAPER))
import run

# Reference replay. Hits, total UTF-16 length, SHA-256 of ordered UTF-8 byte spans.
EXPECTED = {
    "curated/08-words/all-russian": (11478, 53960,
        "089b28e0053fe140bf3cb90cf4aefd7076d85b4115bbe2680c6a7be354a0640d"),
    "curated/08-words/long-russian": (211, 2747,
        "09e7f0ba74d407ed4be56ab788e015c01919a4047293c53d971140fac18ca5d6"),
    "curated/10-bounded-repeat/letters-ru": (3475, 32685,
        "d7287722b9d4fe5c243c7ed7bd1365d3f9536370400b68527901a3060a5274d1"),
}


def verify(work, java, measure, inputs_only):
    cases = {c["case"]: c for c in json.loads((PAPER / "cases.json").read_bytes())["cases"]}
    with chdir(work):
        fixtures = {key: run.fixture(cases[key]) for key in EXPECTED}
        if inputs_only:
            print("Verified all three inputs, patterns and case flags.")
            return
        print("Core JAR SHA-256", run.DIGEST(Path("core.jar").read_bytes()))
        classpath = os.pathsep.join(("core.jar", "classes"))
        budget = ["200", "400"] if measure else ["0", "0"]
        for key, (folder, data) in fixtures.items():
            cmd = [java, "-Xms256m", "-Xmx3g", "-XX:+UseG1GC", "-cp", classpath,
                   "Cyrillic", str(folder), *budget]
            raw = subprocess.check_output(cmd, timeout=60)
            row = run.decode(data, raw, "java")
            actual = row["hits"], row["length"], row["spans"]
            run.require(actual == EXPECTED[key], f"{key} replay mismatch {actual}")
            # Both managed adapters sum UTF-16 units for the two word cases.
            run.require(row["answer"] == cases[key]["expected"]["resharp"], f"{key} model answer")
            print(key, row["hits"], "spans verified", row["spans"])
            if measure:
                print("  Single-process median", row["median_ns"], "ns")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path, help="Directory containing data/, classes/ and core.jar")
    p.add_argument("--java", default="java", help="Command on PATH or absolute path to java")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--measure", action="store_true", help="Use 200 ms warmup and 400 ms measurement targets")
    group.add_argument("--inputs-only", action="store_true", help="Check prepared fixtures without Java")
    args = p.parse_args()
    verify(args.work, args.java, args.measure, args.inputs_only)
