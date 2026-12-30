"""Optional oracle checks on the small controls. No timing or JVM needed.

Requires Python 3.11+ and regex==2025.11.3. Reads only the two synthetic cases.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

import regex


def check(value, expected, what):
    if value != expected:
        raise ValueError(f"Mismatch in {what}")


def verify(folder, values):
    expected = (folder / "gold.sha").read_text().split()[0]
    count = int((folder / "gold.count").read_text())
    check(len(values), count, "count")
    stream = b"".join(struct.pack(">" + "I"*len(v), *v) for v in values)
    check(hashlib.sha256(stream).hexdigest(), expected, "ordered output")
    return dict(case=folder.name, count=count, sha256=expected)


def word_control(folder):
    text = (folder/"input.txt").read_bytes().decode()
    patterns = (folder/"patterns.txt").read_text().splitlines()
    # Deliberately simple, independent of the full oracle's trie.
    def units(i):
        return len(text[:i].encode("utf-16-be"))//2
    hits = [(k, units(i), units(i+len(w))) for k,w in enumerate(patterns)
            for i in range(len(text)) if text.startswith(w, i)]
    return verify(folder, hits)


def rule_control(folder, spelling):
    rows = (folder/"input.txt").read_bytes().removesuffix(b"\n").split(b"\n")
    rules = (folder/spelling).read_bytes().removesuffix(b"\n").split(b"\n")
    # Python regex 2025.11.3 spells its strict end-of-text assertion \Z.
    patterns = [regex.compile(p.replace(rb"\z",rb"\Z"), regex.ASCII|regex.VERSION1) for p in rules]
    check(len(patterns), 221, "rule count")
    hits = [(i,j) for i,row in enumerate(rows) for j,p in enumerate(patterns) if p.search(row)]
    return dict(source=spelling, **verify(folder, hits))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", type=Path)
    root = parser.parse_args().fixtures
    check(regex.__version__, "2025.11.3", "regex version")
    results = [word_control(root/"sanity-words")]
    results.extend(rule_control(root/"sanity-rules", f) for f in ("patterns.txt","patterns-java.txt"))
    print(json.dumps(dict(reference_regex=regex.__version__, controls=results), indent=2))


if __name__ == "__main__":
    main()
