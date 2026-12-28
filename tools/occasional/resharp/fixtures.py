"""Provision and verify the 18 occasional workloads for the RE# comparison.

Use an external work directory. Source downloads require an explicit --fetch.
Generated inputs stay local, including Loghub's LICENSE beside each copy.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


INDEX_SHA256 = "da93aae4786024efd35a7c4ef75ec933cac14ac0c428910e0d5b0e2921ea845a"
CASES = (
    "bgl-events", "bgl-fields", "hdfs-events", "hdfs-fields", "issue-keywords",
    "rust-identifiers", "rust-structure", "rust-structure-full", "sherlock-casing",
    "sherlock-dense", "sherlock-miss", "sherlock-space", "slice-keywords", "subtitles-zh",
    "thunderbird-events", "thunderbird-fields", "wuthering-10k", "wuthering-1k",
)
REBAR = "https://github.com/BurntSushi/rebar.git"


def verify(data: Path) -> dict:
    """Check the manifest before trusting its paths, oracle values or hashes."""
    index = data / "index.json"
    if data.is_symlink() or index.is_symlink() or not index.is_file():
        raise ValueError(f"Expected a local workdata directory and regular {index}")
    payload = index.read_bytes()
    if hashlib.sha256(payload).hexdigest() != INDEX_SHA256:
        raise ValueError(f"Unexpected SHA-256 for {index}")
    specs = json.loads(payload)
    if tuple(sorted(specs)) != CASES:
        raise ValueError("Expected exactly the 18 pinned workloads")
    for case, spec in specs.items():
        folder = data / case
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError(f"Expected a local fixture directory at {folder}")
        for name, expected in spec["hashes"].items():
            path = folder / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Missing or non-regular fixture file {path}")
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                    raise ValueError(f"Unexpected SHA-256 for {path}")
    return specs


def _rebar(repo: Path, revision: str) -> None:
    """Fetch a single pinned tree into a new bare cache. Leave existing repos alone."""
    if repo.exists():
        return
    with tempfile.TemporaryDirectory(dir=repo.parent) as scratch:
        bare = Path(scratch) / "rebar"
        subprocess.run(["git", "init", "--quiet", "--bare", str(bare)], check=True)
        subprocess.run(
            ["git", "-C", str(bare), "fetch", "--depth=1", "--no-tags",
             "--no-recurse-submodules", REBAR, revision],
            env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https",
                     GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1"),
            check=True, timeout=300,
        )
        bare.rename(repo)


def _download(folder: Path, url: str, name: str, digest: str) -> None:
    """Cache a missing original only after validating its pinned content."""
    path = folder / name
    if path.exists():
        return
    payload = subprocess.check_output(
        ["curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3", "--max-time", "90",
         "--max-filesize", "2097152", url + name]
    )
    if hashlib.sha256(payload).hexdigest() != digest:
        raise ValueError(f"Unexpected SHA-256 for {name}")
    folder.mkdir(mode=0o700, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(payload)


def provision(data: Path, *, cache: Path, fetch: bool = False) -> dict:
    """Generate in a temporary directory, publishing only fully verified inputs."""
    if data.exists() or data.is_symlink():
        return verify(data)

    # Reuse the occasional suite's exact pattern construction and independent span oracle.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    try:
        import prepare
        import text_cases
        import log_cases
    finally:
        sys.path.pop(0)

    repo, books, logs = cache / "rebar", cache / "book", cache / "loghub"
    if fetch:
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        _rebar(repo, text_cases.REVISION)
        raw = text_cases.BOOK_SOURCE.replace("github.com/", "raw.githubusercontent.com/").replace(
            "/tree/", "/"
        )
        _download(books, raw, "wuthr10.txt", text_cases.BOOK_HASH)
        # The original suite's book URL predates a hyphen-to-dot word list
        # correction. Use the exact vocabulary whose digest the suite pins.
        words = ("https://raw.githubusercontent.com/la3lma/rmatch/"
                 "507dd2ff5b792e07ec142a8913e5a91f10dd74af/rmatch-tester/corpus/")
        _download(books, words, "real-words-in-wuthering-heights.txt", text_cases.LIST_HASH)
        _download(logs, log_cases.RAW + "/", "LICENSE", log_cases.LICENSE)
        for group, digest in log_cases.DIGESTS.items():
            _download(logs, f"{log_cases.RAW}/{group}/", f"{group}_2k.log", digest)
    elif not all(path.is_dir() for path in (repo, books, logs)):
        raise FileNotFoundError(f"Populate {cache} with rebar, book and loghub or pass --fetch")

    data.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=data.parent) as scratch:
        staged = Path(scratch) / "workdata"
        prepare.prepare(staged, rebar=repo, book_root=books, logs=logs, fetch=False)
        specs = verify(staged)
        staged.rename(data)
    return specs


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True, type=Path, help="External working directory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--fetch", action="store_true", help="Fetch missing pinned sources")
    mode.add_argument("--verify-only", action="store_true", help="Verify existing workdata offline")
    args = parser.parse_args()
    data = args.work / "workdata"
    if args.verify_only:
        verify(data)
    else:
        provision(data, cache=args.work / "sources", fetch=args.fetch)
    print(f"Verified {len(CASES)} workloads, index SHA-256 {INDEX_SHA256}")
