"""Prepare the POPL 2025 Rebar cases from pinned source. No engine runs here."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
ARCHIVE = "324756cefe703d3a0c582ce42dc149a69cadd8a9"
UPSTREAM = "11a62af1c9175654aa8bdf4135fc2912bc36c3ff"
ORIGIN = "https://raw.githubusercontent.com/BurntSushi/rebar/" + UPSTREAM + "/benchmarks/"
GROUPS = (
    ("01-literal", "02-literal-alternate"),
    ("08-words", "10-bounded-repeat"),
    ("14-quadratic",),
    ("03-date", "12-dictionary", "06-cloud-flare-redos"),
    ("01-date-dictionary", "02-monster", "07-long-matches"),
)
UNSUPPORTED = {"03-date/unicode", "08-words/all-russian", "08-words/long-russian",
               "10-bounded-repeat/letters-ru", "01-date-dictionary/date"}
JNI = {"01-literal/sherlock-zh": "wide", "02-literal-alternate/sherlock-en": "literals"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def lines(data, start, end):
    # bstr lines_with_terminator(), take(end).skip(start). Preserve the final LF.
    parts = data.split(b"\n")
    stop = min(len(parts), end if end is not None else len(parts))
    return b"\n".join(parts[start:stop]) + (b"\n" if start < stop < len(parts) else b"")


def transform(definition, read):
    rule, text = definition["regex"], definition["haystack"]
    if isinstance(rule, dict):
        raw = read("regexes/" + rule["path"]).decode()
        if rule.get("literal") and rule["per-line"] == "alternate":
            words = raw.splitlines()
            if not all(re.fullmatch("[A-Za-z' ]+", w) for w in words):
                raise ValueError("Recheck dictionary escaping")
            rule = "|".join("(?:" + w + ")" for w in words)
        else:
            rule = raw.strip()
    if isinstance(text, str):
        data = text.encode()
    else:
        data = read("haystacks/" + text["path"]) if "path" in text else text["contents"].encode()
        data = lines(data, text.get("line-start", 0), text.get("line-end"))
        data *= text.get("repeat", 1)
    data.decode("utf-8")
    return rule.encode(), data


def prepare(dest, archive=None, baseline=False):
    pins = json.loads((HERE / "cases.json").read_bytes())
    cache = {}

    def read(path):
        if path not in cache:
            if path not in pins["sources"]:
                raise ValueError("Unpinned input " + path)
            if archive:
                data = subprocess.check_output(["git", "-C", str(archive), "cat-file", "blob",
                                                ARCHIVE + ":benchmarks/" + path])
            else:
                data = subprocess.check_output([
                    "curl", "-q", "--proto", "=https", "--proto-redir", "=https",
                    "--max-time", "90", "--retry", "2", "-fsSL", ORIGIN + path,
                ])
            if sha(data) != pins["sources"][path]["artifact" if archive else "upstream"]:
                raise ValueError("Input changed " + path)
            cache[path] = data
        return cache[path]

    dest.mkdir(parents=True, exist_ok=False)
    rows = []
    for case in pins["cases"]:
        if case["stage"] == 5 and baseline:
            continue
        name, label = case["case"].rsplit("/", 1)
        defs = tomllib.loads(read("definitions/" + name + ".toml").decode())["bench"]
        definition, = [d for d in defs if d["name"] == label]
        pattern, data = transform(definition, read)
        if sha(pattern) != case["pattern_sha256"] or sha(data) != case["input_sha256"]:
            raise ValueError("Transformed fixture changed " + name)
        folder = dest / case["case"]
        folder.mkdir(parents=True)
        (folder / "pattern.txt").write_bytes(pattern)
        (folder / "input.txt").write_bytes(data)
        (folder / "case.txt").write_text("\n".join(map(str, [case["case"], case["model"],
                         int(case["ignore_case"]), int(case["unicode"]), case["jni"]])) + "\n")
        rows.append(case)
    (dest / "index.json").write_text(json.dumps(rows, indent=2) + "\n")
    print(f"Verified {len(rows)} cases in {dest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--rebar", type=Path, help="Exported artifact Git checkout including .git")
    group.add_argument("--fetch-baseline", action="store_true", help="27 cases from pinned upstream")
    args = parser.parse_args()
    prepare(args.destination, args.rebar, args.fetch_baseline)
