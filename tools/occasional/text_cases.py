"""Build opt-in real-text benchmark cases from local inputs using Python 3.11+.

Rebar definitions pin the pattern order and original bytes. Their own counts
can mean selected matches or total span lengths. This adapter counts every
overlapping match of every registration. Preserve UTF-8, BOMs and line endings
when reading the corpus, and trailing spaces when loading patterns.tsv.

The offset oracle converts inclusive Python starts and exclusive Python ends to
UTF-16 code units before hashing. Hyperscan sees UTF-8 bytes. Only match counts
are comparable to the stock hsbench callback. A separate RE2/J find() loop per
registration can miss events when self_overlap is true on the pinned text.
"""

from __future__ import annotations

import bisect
import collections
import hashlib
import os
import re
import subprocess
import tomllib
from pathlib import Path

REVISION = "463d00f31887e84c38467805b9e3122c314b9521"
SOURCE = f"https://github.com/BurntSushi/rebar/blob/{REVISION}/benchmarks/"
BOOK_SOURCE = (
    "https://github.com/la3lma/rmatch/tree/"
    "b59894d73e90caf917bc723bce73ac2012ab6f35/rmatch-tester/corpus/"
)
BOOK_HASH = "44ea6e83ae3cd1ee15262e07344611910ecfd7dbfd6524b977e9f0f5af9cf260"
LIST_HASH = "103cd748390b7407ab75284ef6f72c334b4e78d7ae9148e11aa0e8a23287895b"
TOOLS_HASH = "7d43cc8dfd053b083b809bd7ce7d4a074f2fd24a6b7ec38908b3966f3324fa36"

# Each entry pins the raw event count, then the SHA-256 values of corpus.bin,
# patterns.tsv and the sorted event stream. Check the inputs before scanning.
PINS = {
    "issue-keywords": (
        4905,
        "39786e37db71a3ec12138e66f0cb86b3b4a4405f040fd4875d346e3a1fbe2dd6",
        "52004d1399530c8d93422a9b8dc0101098bd1faa4bcd84b89449f510d1e3dc41",
        "4c4b1a70d3cd2fcbe6081356b18bb1ef1e623e57758a52fa0783b7d0ee592ca6",
    ),
    "slice-keywords": (
        4940,
        "3fba7273b2cb5c231d5175962ee69c82653e1f2772cad6355948837dc10b43fd",
        "c6eda4839f0d9ffcfdeda24893d3e36a76e112cb21ff903729fb303aa61281b6",
        "73b6230747ee37908ca580410d085c32b7e8b463cd97bbdb0c223783b242e96a",
    ),
    "sherlock-casing": (
        102,
        "242ec73a70f0a03dcbe007e32038e7deeaee004aaec9a09a07fa322743440fa8",
        "45302d6885e53d4bbd9fee0eb8c7ee9ce2c11ce6790c07cc974ad143cd4dfadc",
        "2aeaed51aa9cda95436d989a4098a188c5bff3c92107630ca3b53e09ecf644f6",
    ),
    "sherlock-miss": (
        0,
        "242ec73a70f0a03dcbe007e32038e7deeaee004aaec9a09a07fa322743440fa8",
        "48c0c4df50594d945f8e50287179c4e24f2cbe3ca3a7523f76f3036e41ed1567",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    "sherlock-dense": (
        7218,
        "242ec73a70f0a03dcbe007e32038e7deeaee004aaec9a09a07fa322743440fa8",
        "98cb06106f7d31cd2e1aecc1b53466ed417164081eb5833d600184a85a384845",
        "45b1f5ae9abea145ea73f20ae6346514827fc0a8e8fd7390ab66bdee9af4ec7f",
    ),
    "subtitles-zh": (
        30,
        "f129e81928c58ecbba0ccbb63b36679355345248df057d1e9ded670d6e9c964b",
        "df73b4d5c16c80a150b2d9cbebb6e2b8c0cc4dd6e0f7c559febf97969f4c717d",
        "fe324196e08b0b5a040197bc1b65c3e672f37b0853479a4a421fc7f6088c1002",
    ),
    "sherlock-space": (
        97,
        "242ec73a70f0a03dcbe007e32038e7deeaee004aaec9a09a07fa322743440fa8",
        "6bb67633cfd113de2b9232b35e6af3480435992b254ea904bd9ca01bb995dfeb",
        "874f4d7c00afa081fe8566fd911aedb587b2713199d558e8a358f185d1e4eb25",
    ),
    "wuthering-1k": (
        9073,
        "44ea6e83ae3cd1ee15262e07344611910ecfd7dbfd6524b977e9f0f5af9cf260",
        "4b182a3412e6543542e1d9d09eff1e00c9ca31a19bdb6721376135cbdbe7a17c",
        "7e1194ccbe750f001c214503daff73157e7e4bf40327d53952674784fe03b560",
    ),
    "rust-identifiers": (
        17142,
        "7a3a07dd050bdaacf5316a5b8d4fe7e17389bf96d21b36a775bf49a142f49f95",
        "02be6f3ae7379c9098d162b9150c8e95964fcccc3dde0bf71e75711d28df1de1",
        "c34cd09aba951316d11d2cb4c9cb03d908513f4006c2cd82c9a42c6ccd734d05",
    ),
    "rust-structure-full": (
        66643,
        TOOLS_HASH,
        "26d2c03f249da8178189c77e408b12cebfb0e8caa6fe7ca808990a3bae3effda",
        "d5ecf19660fc46ccada2f78695719d29a61102d8a259b6411ecc70b127a2535a",
    ),
    "rust-structure": (
        7282,
        "7a3a07dd050bdaacf5316a5b8d4fe7e17389bf96d21b36a775bf49a142f49f95",
        "26d2c03f249da8178189c77e408b12cebfb0e8caa6fe7ca808990a3bae3effda",
        "a7cf4a9905db8411fb1af9fc4b081380a5c5325b954c31239afdd9d74a0f2804",
    ),
    "wuthering-10k": (
        164429,
        "44ea6e83ae3cd1ee15262e07344611910ecfd7dbfd6524b977e9f0f5af9cf260",
        "2c9ec794681da7339bdef1e3d58b6f04df2e4bd652756938839fcbd903d88bf9",
        "0ee089e2bfc8f0d8a01257b956042e22566474381c7ea8d07e3663255572eb26",
    ),
}

BOOK_NOTICE = "Project Gutenberg text. Keep its embedded notices and distribution terms."
SOURCE_NOTICE = "Check the original source code license and attribution before redistribution."
SUBTITLE_NOTICE = "OpenSubtitles sample. Redistribution rights unverified. Keep local."

# case key, upstream benchmark ID, description and corpus notice
STOCK = [
    (
        "issue-keywords",
        "aho-corasick/dictionary/i787-noword",
        "Overlapping Rust keywords on the regex issue 787 input.",
        SOURCE_NOTICE,
    ),
    (
        "slice-keywords",
        "aho-corasick/teddy/reported-i787-keywords",
        "Rust keyword substrings in bstr slice source.",
        SOURCE_NOTICE,
    ),
    (
        "sherlock-casing",
        "aho-corasick/teddy/sherlock5-nocase-ascii",
        "All 32 ASCII case variants of Sherl on English prose.",
        BOOK_NOTICE,
    ),
    (
        "sherlock-miss",
        "imported/sherlock/no-match-really-common",
        "Three common letters in a combination absent from the book.",
        BOOK_NOTICE,
    ),
    (
        "sherlock-dense",
        "imported/sherlock/the-lower",
        "Frequent lowercase the substring on the same English text.",
        BOOK_NOTICE,
    ),
    (
        "subtitles-zh",
        "curated/01-literal/sherlock-zh",
        "Chinese name search in OpenSubtitles.",
        SUBTITLE_NOTICE,
    ),
    (
        "sherlock-space",
        "imported/sherlock/name-whitespace",
        "Sherlock and Holmes separated by whitespace.",
        BOOK_NOTICE,
    ),
]

# A lexical search in Rust source, including comments and quoted strings.
# Each repeated ASCII class has a terminator outside that class. Alternatives
# are disjoint and optional "mut " has an unambiguous following identifier.
# Two of the expressions deliberately end with a space.
RUST_RULES = [
    r"fn [A-Za-z_][A-Za-z0-9_]*\(",
    r"(mod|use) [a-z_][a-z0-9_]*::",
    r"let (mut )?[a-z_][a-z0-9_]* =",
    r"(struct|enum|trait) [A-Za-z][A-Za-z0-9_]* ",
    r"impl [A-Za-z_][A-Za-z0-9_]* for ",
    r"pub (const|static) [A-Z_][A-Z0-9_]*:",
    r"(std|core|crate|self|super)::[a-z_][a-z0-9_]*::",
    r"(assert|assert_eq|assert_ne|panic)!\(",
    r"\.([a-z_][a-z0-9_]*)\(\)",
    r"::[a-z_][a-z0-9_]*\(",
]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check(label: str, actual, expected) -> None:
    if actual != expected:
        raise ValueError(f"{label} mismatch, expected {expected!r}, got {actual!r}")


def _blob(rebar: Path, path: str) -> bytes:
    """Read the pinned tree without checking it out or fetching missing blobs."""
    revision_path = f"{REVISION}:benchmarks/{path}"
    cmd = ["git", "-C", str(rebar), "show", revision_path]
    result = subprocess.run(
        cmd,
        capture_output=True,
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL=""),
    )
    if result.returncode:
        reason = result.stderr.decode(errors="replace").strip()
        raise ValueError(f"Missing local Rebar object {revision_path}. {reason}")
    return result.stdout


def _literal_events(text: str, patterns: list[str]):
    """Walk a plain prefix tree independently at every possible start."""
    root = {}
    for rule, word in enumerate(patterns, 1):
        node = root
        for ch in word:
            node = node.setdefault(ch, {})
        node[None] = rule
    for start in range(len(text)):
        end, node = start, root
        while end < len(text) and text[end] in node:
            node = node[text[end]]
            end += 1
            if None in node:
                yield node[None], start, end


def _regex_events(text: str, patterns: list[str]):
    """Use lookahead to keep all starts. Pinned rules have only one end per start."""
    for rule, pattern in enumerate(patterns, 1):
        for match in re.finditer(f"(?=({pattern}))", text, re.ASCII):
            yield rule, *match.span(1)


def _oracle(text: str, patterns: list[str], regex: bool) -> dict:
    astral = [i for i, ch in enumerate(text) if ord(ch) > 0xFFFF]

    def units(offset):
        return offset + bisect.bisect_left(astral, offset)

    # Both generators visit starts in ascending order within each registration.
    last_end = {}
    self_overlap = False
    seen = set()
    lines = []
    generate = _regex_events if regex else _literal_events
    for rule, start, end in generate(text, patterns):
        if end <= start or (rule, end) in seen:
            raise ValueError(f"Ambiguous or empty event for rule {rule} at {start}..{end}")
        seen.add((rule, end))
        if start < last_end.get(rule, 0):
            self_overlap = True
        last_end[rule] = end
        lines.append(f"{rule}:{units(start)}:{units(end)}\n")
    return dict(
        hits=len(lines),
        spans=_sha("".join(sorted(lines)).encode("ascii")),
        utf16=units(len(text)),
        rules_with_hits=len(last_end),
        self_overlap=self_overlap,
    )


def _emit(
    output: Path, key: str, data: bytes, patterns: list[str], *, regex=False, **notes
) -> dict:
    """Write only validated inputs. Reject drift even with Python -O."""
    if len(patterns) != len(set(patterns)) or any(
        not p or re.search(r"[\r\n\t]", p) for p in patterns
    ):
        raise ValueError(f"Duplicate or invalid registration in {key}")
    if not regex and any(re.search(r"[.^$*+?{}|\\()\[\]]", p) for p in patterns):
        raise ValueError(f"Metacharacter in literal set {key}")
    rows = "".join(f"{i}\t{p}\n" for i, p in enumerate(patterns, 1))
    hs = "".join(str(i) + ":/" + p.replace("/", r"\/") + "/\n" for i, p in enumerate(patterns, 1))
    files = {
        "corpus.bin": data,
        "patterns.tsv": rows.encode(),
        "patterns.hs": hs.encode(),
    }
    hashes = {name: _sha(raw) for name, raw in files.items()}
    hits, corpus_hash, tsv_hash, spans = PINS[key]
    _check(key + " input", hashes["corpus.bin"], corpus_hash)
    _check(key + " expressions", hashes["patterns.tsv"], tsv_hash)
    oracle = _oracle(data.decode("utf-8"), patterns, regex)
    _check(key + " event count", oracle["hits"], hits)
    _check(key + " event digest", oracle["spans"], spans)
    dest = output / key
    dest.mkdir(parents=True, exist_ok=True)
    for name, raw in files.items():
        (dest / name).write_bytes(raw)
    return dict(
        bytes=len(data),
        patterns=len(patterns),
        hashes=hashes,
        hs=True,
        kind="regex" if regex else "literal",
        contract="All overlapping events, 1-based IDs, half-open UTF-16 spans, "
        "lexically sorted ASCII id:start:end lines with LF. Hyperscan count only.",
        **oracle,
        **notes,
    )


def _stock(output: Path, rebar: Path, key: str, case: str, description: str, notice: str) -> dict:
    group, name = case.rsplit("/", 1)
    definition = f"definitions/{group}.toml"
    table = tomllib.loads(_blob(rebar, definition).decode())
    matches = [b for b in table["bench"] if b["name"] == name]
    _check(case + " definition count", len(matches), 1)
    bench = matches[0]
    if set(bench["haystack"]) != {"path"} or bench.get("case-insensitive"):
        raise ValueError(f"Unsupported input transformation in {case}")
    path = "haystacks/" + bench["haystack"]["path"]
    patterns = bench["regex"]
    if isinstance(patterns, dict):
        _check(case + " split mode", patterns["per-line"], "pattern")
        patterns = _blob(rebar, "regexes/" + patterns["path"]).decode().splitlines()
    if isinstance(patterns, str):
        patterns = [patterns]
    return _emit(
        output,
        key,
        _blob(rebar, path),
        patterns,
        regex=key == "sherlock-space",
        description=description,
        source=SOURCE + path,
        license=notice,
        definition=SOURCE + definition,
        rebar_case=case,
        rebar_expected=bench["count"],
        rebar_model=bench["model"],
        transformation="Original bytes, patterns and registration order. "
        "The event count includes overlaps. Upstream may select "
        "non-overlapping hits or sum lengths.",
    )


def _source_cases(output: Path, rebar: Path) -> dict:
    path = "haystacks/rust-src-tools-3b0d4813.txt"
    full = _blob(rebar, path)
    _check("Rust tools source", _sha(full), TOOLS_HASH)
    text = full[:524288].rsplit(b"\n", 1)[0] + b"\n"
    vocab_path = "haystacks/bstr-ext-slice-65993b58.txt"
    vocab = _blob(rebar, vocab_path)
    freq = collections.Counter(re.findall(rb"[A-Za-z_][A-Za-z0-9_]{3,}", vocab))
    names = [w.decode() for w in sorted(freq, key=lambda s: (-freq[s], s))[:512]]
    common = dict(
        source=SOURCE + path,
        license=SOURCE_NOTICE,
        derived=True,
        original_sha256=TOOLS_HASH,
    )
    window = "Longest complete-line prefix of 512 KiB"
    lexical = dict(
        description="Scan declarations, imports, calls and macros together.",
        transformation="Ten lexical rules including comments and strings. "
        "Each repetition ends at a delimiter outside its ASCII class.",
        regex=True,
        **common,
    )
    return {
        "rust-identifiers": _emit(
            output,
            "rust-identifiers",
            text,
            names,
            description="Transfer identifier-like terms from bstr to Rust tools source.",
            transformation="Rank ASCII runs of four or more identifier characters "
            "in bstr by frequency, breaking ties lexically. Scan for "
            "the first 512 case-sensitive substrings in unmodified text.",
            vocabulary_source=SOURCE + vocab_path,
            vocabulary_sha256=_sha(vocab),
            window=window,
            **common,
        ),
        "rust-structure": _emit(
            output,
            "rust-structure",
            text,
            RUST_RULES,
            window=window,
            **lexical,
        ),
        "rust-structure-full": _emit(
            output,
            "rust-structure-full",
            full,
            RUST_RULES,
            window="Entire input",
            overlap_note="Rule 7 matches overlapping paths such as super::super::super::.",
            **lexical,
        ),
    }


def _books(output: Path, book_root: Path) -> dict:
    data = (book_root / "wuthr10.txt").read_bytes()
    vocab = (book_root / "real-words-in-wuthering-heights.txt").read_bytes()
    _check("Wuthering Heights", _sha(data), BOOK_HASH)
    _check("Wuthering Heights word list", _sha(vocab), LIST_HASH)
    words = sorted({w for w in vocab.decode().splitlines() if re.fullmatch("[A-Za-z0-9_ ]+", w)})
    cases = {}
    for size in (1000, 10000):
        key = f"wuthering-{size // 1000}k"
        cases[key] = _emit(
            output,
            key,
            data,
            words[:size],
            source=BOOK_SOURCE,
            license=BOOK_NOTICE,
            description=f"Wuthering Heights with {size:,} dictionary entries.",
            transformation="First sorted distinct ASCII words from the same book. "
            "Preserve case, digits, spaces and underscores. Count substrings.",
            wordlist_sha256=LIST_HASH,
            rust_case=f"natural/wuthering-ascii-{size}",
        )
    return cases


def build(output: Path, rebar: Path, book_root: Path | None = None) -> dict:
    """Return the manifest after creating one subdirectory per workload.

    Supply a local Rebar checkout containing REVISION. For the optional books
    use rmatch-tester/corpus from Java rmatch or benchmarks/fixtures/wuthering-heights
    from Rustmatch. Use a fresh output directory when changing case selections.
    """
    cases = {row[0]: _stock(output, rebar, *row) for row in STOCK}
    cases.update(_source_cases(output, rebar))
    if book_root is not None:
        cases.update(_books(output, book_root))
    return cases
