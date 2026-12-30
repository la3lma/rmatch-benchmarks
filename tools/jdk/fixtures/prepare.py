#!/usr/bin/env python3
"""Prepare fixed Java Pattern / rmatch RC2 parity fixtures offline. Requires Python 3.11+."""
import argparse
from bisect import bisect_left
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import tomllib


BOOK = "https://raw.githubusercontent.com/la3lma/rmatch/b59894d73e90caf917bc723bce73ac2012ab6f35/rmatch-tester/corpus/"
REBAR = "https://raw.githubusercontent.com/BurntSushi/rebar/463d00f31887e84c38467805b9e3122c314b9521/benchmarks/haystacks/"
SOURCES = {
    "book": (BOOK + "wuthr10.txt", "44ea6e83ae3cd1ee15262e07344611910ecfd7dbfd6524b977e9f0f5af9cf260"),
    "vocab": (BOOK + "real-words-in-wuthering-heights.txt", "103cd748390b7407ab75284ef6f72c334b4e78d7ae9148e11aa0e8a23287895b"),
    "toml": ("https://raw.githubusercontent.com/gitleaks/gitleaks/v8.30.1/config/gitleaks.toml",
             "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf"),
    "rust": (REBAR + "rust-src-tools-3b0d4813.txt",
             "7d43cc8dfd053b083b809bd7ce7d4a074f2fd24a6b7ec38908b3966f3324fa36"),
    "jar": ("https://repo.maven.apache.org/maven2/no/rmz/rmatch/3.0.0-RC2/rmatch-3.0.0-RC2.jar",
            "eb2e44e70b2719abd9b7aeafa899e1996a81636dc03c7b49298397307c1758ec"),
}
# The published Wuthering oracle sorts ASCII "1-based id:start:end\n" as text.
# We verify it before switching to 0-based binary tuples for this comparison.
BOOK_PINS = {
    1000: (9073, "4b182a3412e6543542e1d9d09eff1e00c9ca31a19bdb6721376135cbdbe7a17c",
           "7e1194ccbe750f001c214503daff73157e7e4bf40327d53952674784fe03b560"),
    10000: (164429, "2c9ec794681da7339bdef1e3d58b6f04df2e4bd652756938839fcbd903d88bf9",
            "0ee089e2bfc8f0d8a01257b956042e22566474381c7ea8d07e3663255572eb26"),
}
# Regenerated independently by searching the two matching rule IDs identified in
# the original report. The full binary stream is checked against its published pin.
PAIRS = [(66163,77), (66214,77), (73267,77), (73275,77), (73480,77),
         (147593,199), (147602,199), (147611,199), (147620,199), (147629,199),
         (147640,199), (179978,199), (196329,77), (200917,199)]
PAIR_HASH = "f94300ff1e09e1398d98e0e7ba82379bc72bc3d8b273715046b5ec695fcab9f0"
RECORD_HASH = "1ed9477fcb6abd7e28b8c691fb8346df98ac10319bb50d5d8c7e36d78c00ee49"
PATTERN_HASH = "a8fc2c16e14af94486bf1b9321326d6eb13cfd463f96046704425ebec0ee40ac"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(got, expected, note):
    if got != expected:
        raise ValueError(f"{note}: got {got!r}, expected {expected!r}")


def lines(values):
    return b"".join(v.encode("ascii") + b"\n" for v in values)


def digest(rows, width):
    pack = struct.Struct(">" + "I"*width).pack
    h = hashlib.sha256()
    for row in rows:
        h.update(pack(*row))
    return h.hexdigest()


def emit(target, patterns, names, data, events, *, java=None, **info):
    check(len(patterns), len(names), "one name per registration")
    check(events, sorted(events), "canonical event order")
    if not events or len(events) != len(set(events)):
        raise ValueError("empty or duplicate output events")
    target.mkdir()
    fields = {"patterns.txt":lines(patterns), "names.txt":lines(names), "input.txt":data}
    if java is None:
        fmt = "rule,start,end (all overlapping, half-open UTF-16 spans)"
        width = 3
    else:
        fields["patterns-java.txt"] = lines(java)
        fmt = "record,rule (one hit per record and registration)"
        width = 2
        if not data.endswith(b"\n") or not data.isascii():
            raise ValueError("Invalid records")
        info.update(records=data.count(b"\n"), bytes_excluding_lf=len(data)-data.count(b"\n"))
    gold = digest(events, width)
    fields["gold.sha"] = (gold + "  hits.bin\n").encode()
    fields["gold.count"] = f"{len(events)}\n".encode()
    for name, datafile in fields.items():
        (target/name).write_bytes(datafile)
    return dict(patterns=len(patterns), unique_patterns=len(set(patterns)), bytes=len(data),
                count=len(events), gold_sha256=gold, format=fmt, **info,
                files={key:sha(value) for key,value in fields.items()})


def word_events(data, patterns):
    text = data.decode("utf-8")
    astral = [i for i,c in enumerate(text) if ord(c)>65535]
    def units(offset):
        return offset + bisect_left(astral, offset)
    # Independent literal trie. Keep all registrations and all overlapping starts.
    root = {}
    for k, word in enumerate(patterns):
        node = root
        for c in word:
            node = node.setdefault(c, {})
        node.setdefault(None, []).append(k)
    events = []
    for start in range(len(text)):
        node = root
        for i in range(start, len(text)):
            node = node.get(text[i])
            if node is None:
                break
            for rule in node.get(None, ()):
                events.append((rule, units(start), units(i+1)))
    return sorted(events)


def books(out, cases, book, vocab):
    words = sorted({w for w in vocab.decode().splitlines() if re.fullmatch("[A-Za-z0-9_ ]+", w)})[:10000]
    check(len(words), 10000, "word count")
    events = word_events(book, words)
    for n, (count, pat, spans) in BOOK_PINS.items():
        name = f"wuthering-{n//1000}k"
        selected = [e for e in events if e[0] < n]
        tsv = lines(f"{i+1}\t{w}" for i,w in enumerate(words[:n]))
        check(sha(tsv), pat, f"{name} registration order")
        check(len(selected), count, name)
        oracle = "".join(sorted(f"{k+1}:{a}:{b}\n" for k,a,b in selected)).encode("ascii")
        check(sha(oracle), spans, f"{name} original count and positions")
        cases[name] = emit(out/name, words[:n], words[:n], book, selected,
                            original_patterns_tsv_sha256=pat, original_event_sha256=spans,
                            description="First N sorted distinct ASCII dictionary literals, case sensitive. "
                                        "Search the complete book verbatim, including line endings.")
    patterns = ["ana","anana","na","ana","xa","absent"]
    data = "🍎banana banana\r\nxanana🍎anana\n".encode()
    cases["sanity-words"] = emit(out/"sanity-words", patterns, patterns, data,
        word_events(data, patterns), description="Synthetic. Includes self-overlap, duplicate registrations, CRLF and supplementary code points.")


def rules(out, cases, catalog, rust):
    entries = tomllib.loads(catalog.decode("utf-8"))["rules"]
    check(len(entries), 222, "TOML rule count")
    check([r["id"] for r in entries if not r.get("regex")], ["pkcs12-file"], "path-only rule")
    names, pats = map(list, zip(*[(r["id"], r["regex"]) for r in entries if r.get("regex")]))
    check(len(set(names)), 221, "distinct content rule IDs")
    check(sha(lines(pats)), PATTERN_HASH, "raw ordered patterns")
    check([i for i,s in enumerate(pats) if Counter(pats)[s]>1], [26,27], "shared rule body")
    check(names[26:28], ["bittrex-access-key","bittrex-secret-key"], "shared expression names")
    java = pats.copy()
    check(names[7], "airtable-personnal-access-token", "POSIX rule")
    check(names[117], "jwt-base64", "named captures")
    java[7] = pats[7].replace("[:alnum:]", "A-Za-z0-9")
    java[117], changes = re.subn(r"\(\?P<[a-zA-Z0-9_]+>", "(?:", pats[117])
    check(changes, 34, "unused named groups")
    check([i for i,p in enumerate(pats) if p != java[i]], [7,117], "Java-only syntax translations")

    def save(name, rows, expected, description, **extra):
        cases[name] = emit(out/name, pats, names, b"".join(row+b"\n" for row in rows), expected,
                           java=java, description=description, **extra)
    air = b"pat" + b"Az7"*4 + b"Q0." + b"a0"*32
    jwt = b"ZXlK" + b"clpYbGZiM0J6SWpwY" + b"Q"*40
    small = [b"", b"nothing to report", air, air.replace(b"Q0",b"Q_"), jwt, jwt[:-1],
             b"BiTtReX = "+b"z"*32+b";", air+b" "+jwt+b" "+air+b"\r",
             b"token: "+b"X"*14, b"sgp_"+b"b"*40, b""]
    sanity = [(2,7),(4,117),(6,26),(6,27),(7,7),(7,117),(8,77),(9,199)]
    save("sanity-rules", small, sanity, "Synthetic. Includes positive and negative checks for both "
         "translated expressions, repeated hits, duplicate rule bodies, CR and empty records.", expected_pairs=sanity)
    check(rust[-1:], b"\n", "terminal LF")
    raw = rust[:-1].split(b"\n")
    records = [r for r in raw if r.isascii()]
    check((len(records), len(raw)-len(records), sum(map(len,records))), (239738,225,7132152), "record statistics")
    check(digest(PAIRS, 2), PAIR_HASH, "original complete ordered-pair oracle")
    save("gitleaks", records, PAIRS, "Full published Rust tools fixture, split only on LF and exclude "
         "non-ASCII records. Keep all other bytes and empty records. Content regexes only.",
         excluded_non_ascii_records=225, expected_pairs=PAIRS)
    check(cases["gitleaks"]["files"]["input.txt"], RECORD_HASH, "original record bytes")
    # Nonrepresentative emergency subset. A separate case so it cannot replace the full result.
    ids = sorted(set(range(0,len(records),32)) | {r for r,k in PAIRS})
    index = {r:i for i,r in enumerate(ids)}
    pairs = [(index[r],k) for r,k in PAIRS]
    save("gitleaks-sample", [records[i] for i in ids], pairs, "Hit-enriched contingency only. Every "
         "32nd filtered record from index 0 plus all matching records, deduplicated by row index in "
         "source order. Do not extrapolate throughput to the full set.",
         deliberately_enriched=True, expected_pairs=pairs, extra_hit_records=len(ids)-len(range(0,len(records),32)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in [*SOURCES, "out"]:
        parser.add_argument("--"+arg, type=Path, required=True)
    args = parser.parse_args()
    content, metadata = {}, {}
    for key, (url, pin) in SOURCES.items():
        data = getattr(args, key).read_bytes()
        check(sha(data), pin, key)
        content[key] = data
        metadata[key] = dict(url=url, bytes=len(data), sha256=pin)
    args.out.mkdir(parents=True, exist_ok=True)
    jar = args.out/"core.jar"
    if jar.exists():
        check(sha(jar.read_bytes()), SOURCES["jar"][1], "existing core.jar")
    else:
        jar.write_bytes(content["jar"])
    root = args.out/"fixtures"
    root.mkdir()
    cases = {}
    rules(root, cases, content["toml"], content["rust"])
    books(root, cases, content["book"], content["vocab"])
    manifest = dict(sources=metadata, preparation_sha256=sha(Path(__file__).read_bytes()),
        binary_contract="Sorted zero-based unsigned 32-bit big-endian tuples, no header.",
        dictionary_names="The literal itself, case and spaces preserved, one per registration.",
        rule_names="Gitleaks v8.30.1 TOML IDs in order. Skip only pkcs12-file, a path-only rule.",
        java_adaptations={"7":"POSIX [:alnum:] inside brackets becomes A-Za-z0-9 for ASCII.",
                          "117":"34 unused (?P<name> groups become (?:. No group reads or backreferences."},
        cases=cases)
    (root/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
    for name, c in sorted(cases.items()):
        print(name, c["patterns"], c.get("records","whole-book"), c["bytes"], c["count"], c["gold_sha256"])


if __name__ == "__main__":
    main()
