"""Prepare optional Loghub samples for Java rmatch and hsbench.

The inputs are Loghub's three 2,000-record samples, pinned by revision and SHA-256.
Use for research or academic work, credit https://github.com/logpai/loghub and
include its original LICENSE whenever copying data. The rules here are custom
recognizers, independent of Loghub's labels. No log contents enter the manifest.
"""

import hashlib
from pathlib import Path
import re
import urllib.request

MAX_BYTES = 2 * 1024 * 1024
REPO = "https://github.com/logpai/loghub"
REV = "dd61d0952749ee7963bde24220d1be5ede023033"
RAW = f"https://raw.githubusercontent.com/logpai/loghub/{REV}"
LICENSE = "9ffa6ae259833cdc6e7ed8a0219fec72ef6455fb457b3c44096cb1ac1f0696d4"
CITE = (
    "Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. "
    "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics. ISSRE 2023."
)
DIGESTS = {
    "HDFS": "7c967000980c086ed55fa6544ba4f05fe66d44622795e890c68caf8bbb635035",
    "BGL": "2a819ea540909db682005c9cf948387a40729b5c2e9f19d430e29ce704825496",
    "Thunderbird": "903bbfa61c34d4803e4adcb0d726ff2eeb9a2e11971243269a2035fa6c3bbeb0",
}
# Each pair uses an identical corpus. These are our recognizers, not Loghub labels.
CASES = {
    "HDFS": {
        "events": (
            "HDFS block transfer, storage and verification messages",
            [
                "Received block",
                "Receiving block",
                "Served block",
                "Deleting block",
                "blockMap updated",
                "Verification succeeded",
                "Got exception while serving",
                "terminating",
                "invalidSet",
                "PacketResponder",
            ],
        ),
        "fields": (
            "HDFS signed block and size tokens, indices, severity and source fields",
            [
                r"blk_-[0-9]+[ \r]",
                r"blk_[0-9]+[ \r]",
                r"size [0-9]+[ \r]",
                r"PacketResponder [0-9] for block",
                r"subdir[0-9]+/",
                r"part-[0-9]+\.",
                r" [A-Z]+ dfs\.",
                r"src: /[0-9]+\.",
            ],
        ),
    },
    "BGL": {
        "events": (
            "Blue Gene/L kernel and application severity, interrupts and error indicators",
            [
                "KERNEL FATAL",
                "APP FATAL",
                "alignment exceptions",
                "floating point",
                "critical input",
                "input interrupts",
                "program interrupt",
                "corrected",
                "generating core",
                "RAS KERNEL",
            ],
        ),
        "fields": (
            "Blue Gene/L component addresses with nested node identifiers, timestamps and diagnostics",
            [
                r"core\.[0-9]+\r",
                r"R[0-9]{2}-M[0-9]-N[0-9A-F]-[CI]:J[0-9]{2}-U[0-9]{2}",
                r"C:J[0-9]{2}-U[0-9]{2}",
                r"I:J[0-9]{2}-U[0-9]{2}",
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{2}\.[0-9]{2}\.[0-9]{2}\.[0-9]{6}",
                r"iar [0-9a-fA-F]{8}",
                r"dear [0-9a-fA-F]{8}",
                r" KERNEL [A-Z]+[ ]",
            ],
        ),
    },
    "Thunderbird": {
        "events": (
            "Thunderbird service, synchronization, topology and warning indicators",
            [
                "synchronized to",
                "NEW SWEEP",
                "topology",
                "configuration",
                "Warning",
                "failed",
                "session",
                "ACPI",
                "datasource",
                "ganglia",
            ],
        ),
        "fields": (
            "Thunderbird daemon names with process IDs, time-of-day fields and clock strata",
            [
                r"ntpd\[[0-9]+\]:",
                r"gmetad\[[0-9]+\]:",
                r"xinetd\[[0-9]+\]:",
                r"crond\[[0-9]+\]:",
                r"sendmail\[[0-9]+\]:",
                r"ib_sm\.x\[[0-9]+\]:",
                r"stratum [0-9]",
                r"[0-9]{2}:[0-9]{2}:[0-9]{2}",
            ],
        ),
    },
}


# Pin the independent overlapping-match oracle as well as the input files.
EXPECTED = {
    "hdfs-events": (2792, "2d21cdfa89413a0a371002d930343fdb64d64c8715d29bd75e53fbaa135e4a6c"),
    "hdfs-fields": (6045, "f14ccfa669be8e6e76bdc42cbd4f4a81b2d9ca12a38f79e33ec66b71684916c7"),
    "bgl-events": (3734, "792f3e54d47ba62f09ef39efb848d4cb6222c56ed202e0e29622badb5c2f0b25"),
    "bgl-fields": (12666, "cb4daca2a26bbf23ba736e3823b2c037f36aae927cee182a8516d6a3ddca8435"),
    "thunderbird-events": (
        2621,
        "0fe2a82fc057c83374dc8d51601767168ac40b5125ede37980bd93ef1af486a4",
    ),
    "thunderbird-fields": (
        4316,
        "8937e53fcf5517184c7abf98487326f85b603805318c8a12577b4946ce5be475",
    ),
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source(sources: Path, name: str, digest: str, fetch: bool) -> bytes:
    path = sources / Path(name).name
    if path.exists():
        with path.open("rb") as src:
            data = src.read(MAX_BYTES + 1)
    elif fetch:
        with urllib.request.urlopen(f"{RAW}/{name}", timeout=20) as src:
            data = src.read(MAX_BYTES + 1)
    else:
        raise FileNotFoundError(
            f"Missing Loghub file {path}. Supply the pinned file or enable fetching."
        )
    if len(data) > MAX_BYTES or _sha(data) != digest:
        raise ValueError(f"Loghub size or SHA-256 mismatch for {name}")
    if not path.exists():
        sources.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(data)
    return data


def _oracle(text: str, patterns: list[str], plain: bool) -> tuple[list[int], str, bool]:
    """Check all starts, including matches skipped by non-overlapping find()."""
    if not text.isascii() or len(patterns) != len(set(patterns)):
        raise ValueError("Expected ASCII input and distinct pattern registrations")
    rows = []
    counts = []
    self_overlap = False
    for ordinal, expr in enumerate(patterns, 1):
        # All rule ends are fixed or delimited. A lookahead admits each valid
        # start without consuming anything, including starts inside other hits.
        spans = [m.span(1) for m in re.finditer(f"(?=({expr}))", text, flags=re.ASCII)]
        if not spans or any(a >= b or "\n" in text[a:b] for a, b in spans):
            raise ValueError(f"Missing, empty or cross-record match for rule {ordinal}")
        if len({b for a, b in spans}) != len(spans):
            raise ValueError(f"Rule {ordinal} has multiple starts for one end")
        if plain:
            positions = []
            pos = text.find(expr)
            while pos >= 0:
                positions.append((pos, pos + len(expr)))
                pos = text.find(expr, pos + 1)
            if spans != positions:
                raise ValueError(f"Literal oracle disagreement for rule {ordinal}")
        # RE2/J's repeated find() skips overlapping hits of the same expression.
        # Hits in different expressions are independent and may overlap freely.
        if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
            self_overlap = True
        counts.append(len(spans))
        rows.extend(f"{ordinal}:{a}:{b}\n" for a, b in spans)
    return counts, _sha("".join(sorted(rows)).encode("ascii")), self_overlap


def build(output: Path, sources: Path, fetch: bool = False) -> dict:
    """Write one self-contained directory per case and return its metadata.

    Sources contains LICENSE and the three original *_2k.log files. With fetch
    enabled only missing files are downloaded. A corrupt file always fails.
    """
    notice = _source(sources, "LICENSE", LICENSE, fetch)
    index = {}
    for group, scenarios in CASES.items():
        name = f"{group}/{group}_2k.log"
        original = _source(sources, name, DIGESTS[group], fetch)
        # Byte-preserving decode keeps CRLF intact. On these ASCII samples UTF-8
        # bytes, Unicode scalar offsets and Java UTF-16 code units coincide.
        text = original.decode("ascii")
        if len(text.splitlines()) != 2000:
            raise ValueError(f"Expected 2,000 records in {name}")
        for category, (description, pats) in scenarios.items():
            key = group.lower() + "-" + category
            counts, digest, self_overlap = _oracle(text, pats, category == "events")
            if (sum(counts), digest) != EXPECTED[key]:
                raise ValueError(f"Loghub event count or span digest mismatch for {key}")
            folder = output / key
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            tsv = "".join(f"{i}\t{p}\n" for i, p in enumerate(pats, 1)).encode("ascii")
            hs = "".join(
                str(i) + ":/" + p.replace("/", r"\/") + "/\n" for i, p in enumerate(pats, 1)
            ).encode("ascii")
            assets = {
                "LICENSE": notice,
                "corpus.bin": original,
                "patterns.tsv": tsv,
                "patterns.hs": hs,
            }
            for file, payload in assets.items():
                (folder / file).write_bytes(payload)
            index[key] = dict(
                description=description,
                source=f"{RAW}/{name}",
                project=REPO,
                revision=REV,
                dataset=group,
                upstream=f"{REPO}/tree/{REV}/{group}",
                attribution=CITE,
                license=f"{REPO}/blob/{REV}/LICENSE",
                terms=(
                    "Research or academic use. Refer to the repository, cite the paper "
                    "where applicable and keep the original LICENSE notice with every copy."
                ),
                patterns=len(pats),
                hits=sum(counts),
                bytes=len(original),
                spans=digest,
                hs=True,
                self_overlap=self_overlap,
                records=2000,
                crlf=original.count(b"\r\n"),
                sha256=DIGESTS[group],
                hashes={k: _sha(v) for k, v in assets.items()},
                per_id_hits=counts,
                contract=(
                    "Raw overlaps. One UTF-8 ASCII block with original CRLF bytes, "
                    "no line joining or normalization. A trailing field separator "
                    "is part of the match where specified. Lexical SHA-256 over "
                    "sorted id:start:end LF lines with 1-based pattern ordinals, "
                    "0-based UTF-16 starts and exclusive ends."
                ),
            )
    return index
