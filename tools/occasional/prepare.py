"""Generate pinned inputs for an explicit, occasional real-workload campaign."""

import argparse
import json
import os
from pathlib import Path

import controls
import log_cases
import text_cases


def prepare(destination, *, rebar=None, book_root=None, logs=None, fetch=False, diagnostics=False):
    if book_root and not rebar:
        raise ValueError("Include the pinned Rebar checkout when supplying a book directory")
    if fetch and not logs:
        raise ValueError("Specify a cache directory with --logs for --fetch")
    if not (rebar or logs or diagnostics):
        raise ValueError("Select --rebar, --logs or --controls")
    destination.mkdir(parents=True, exist_ok=True)
    if (destination / "index.json").exists():
        raise FileExistsError("Use a fresh data directory, or reuse the existing index with run.py")
    sets = {}
    if rebar:
        sets["text"] = text_cases.build(destination, rebar, book_root)
    if logs:
        sets["loghub"] = log_cases.build(destination, logs, fetch)
    if diagnostics:
        sets["diagnostic"] = controls.build(destination)
    cases = {}
    for family, items in sets.items():
        for name, case in items.items():
            if name in cases:
                raise ValueError("Duplicate workload " + name)
            data = (destination / name / "corpus.bin").read_bytes()
            units = len(data.decode("utf-8").encode("utf-16-le")) // 2
            if units != case.get("utf16", units):
                raise ValueError("UTF-16 length mismatch " + name)
            cases[name] = {**case, "utf16": units, "family": family}
            print(f"{name:26} {case['patterns']:6} rules   {case['hits']:8} events")
    tmp = destination / "index.tmp"
    tmp.write_text(json.dumps(cases, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(destination / "index.json")
    return cases


if __name__ == "__main__":
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--rebar", type=Path, help="Existing Rebar checkout with pinned Git objects")
    p.add_argument("--book-root", type=Path, help="Optional rmatch-tester/corpus")
    p.add_argument("--logs", type=Path, help="Cache for pinned Loghub 2k samples and their LICENSE")
    p.add_argument("--fetch", action="store_true", help="Download missing Loghub samples")
    p.add_argument("--controls", action="store_true", help="Include three synthetic diagnostics")
    args = p.parse_args()
    prepare(
        args.data,
        rebar=args.rebar,
        book_root=args.book_root,
        logs=args.logs,
        fetch=args.fetch,
        diagnostics=args.controls,
    )
