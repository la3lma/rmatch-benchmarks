"""Separate diagnostic workloads from the Rustmatch prefix-sharing experiment."""

from hashlib import sha256
from pathlib import Path

COUNT = 8192
# Original bytes and newline-delimited expression lists from Rustmatch Stage 2.
PINS = {
    "unique": (
        "7eeb3a272cbe3f316b60ac4b08e31c8587567ca97d6419dd70c1bcc5409f2995",
        "0f69644b9eca4d2e89a024f8672455b16acd49c84905446f229026c729b77b1a",
    ),
    "mixed": (
        "0569781a56744ee881527aaab297a9112341e5096772b6e7b111a690b589726e",
        "ded65fa17a31cdd2bc97301cd93be79ee8834ebc50c1540ea8e91481e48e367e",
    ),
    "shared": (
        "016796f0fb703e11a805fd127f6370dac65b50bf7ea03634520efafbb0426c5d",
        "bc3012f3b0074c23ded8ed1c649de15509ceaae6773d58340e6df60eca3efe49",
    ),
}
WIDTHS = {"unique": 1, "shared": 64, "mixed": None}


def build(output: Path) -> dict:
    """Vary prefix sharing without varying bytes scanned or expected true events."""
    cases = {}
    for label, width in WIDTHS.items():
        group_count = COUNT // width if width else COUNT // 2 + COUNT // 128
        keys = [sha256(f"stage2:{i}".encode()).hexdigest()[:12] for i in range(group_count)]
        if len(set(keys)) != group_count:
            raise ValueError("Colliding control prefixes")
        corpus = bytearray(b"~" * (8 * 1024 * 1024))
        rules, events = [], []
        for i in range(COUNT):
            if width:
                group = i // width
            else:
                group = i if i < COUNT // 2 else COUNT // 2 + (i - COUNT // 2) // 64
            marker = keys[group]
            rules.append(f"{marker}_[0-9]{{4}}_{i:04x}_z")
            slot = ((i * 4051 + 83) % COUNT) * 1024
            for j in range(8):
                # One match, one near miss, six disabled prefixes in each slot.
                head = marker if j < 2 else marker[:-1] + "g"
                token = f"{head}_{(i * 7 + j) % 10000:04d}_{i:04x}_" + ("z" if j == 0 else "x")
                start = slot + j * 128 + (i + 13 * j) % 64
                end = start + len(token)
                corpus[start:end] = token.encode("ascii")
                if j == 0:
                    events.append(f"{i + 1}:{start}:{end}\n")
        key = "control-" + label
        folder = output / key
        folder.mkdir(exist_ok=True, parents=True)
        files = {
            "corpus.bin": bytes(corpus),
            "patterns.tsv": "".join(f"{i}\t{p}\n" for i, p in enumerate(rules, 1)).encode(),
            "patterns.hs": "".join(f"{i}:/{p}/\n" for i, p in enumerate(rules, 1)).encode(),
        }
        order = ("\n".join(rules) + "\n").encode("ascii")
        if (sha256(corpus).hexdigest(), sha256(order).hexdigest()) != PINS[label]:
            raise ValueError(f"Changed Stage 2 control {label}")
        for file, data in files.items():
            (folder / file).write_bytes(data)
        cases[key] = dict(
            description=f"{label.capitalize()} prefixes with one decoy per match",
            source="Rustmatch Stage 2, controlled prefix sharing",
            patterns=COUNT,
            hits=COUNT,
            bytes=len(corpus),
            self_overlap=False,
            hs=True,
            spans=sha256("".join(sorted(events)).encode()).hexdigest(),
            hashes={name: sha256(data).hexdigest() for name, data in files.items()},
        )
    return cases
