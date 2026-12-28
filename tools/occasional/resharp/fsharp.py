"""Recover one verified package from a public Homebrew bottle or local SDK."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory

# Homebrew dotnet 10.0.400 for Apple Silicon on macOS 26, from its SPDX SBOM.
BOTTLE = "2d6c38d16688574920a6e658b1dbc8e16d998a66aa0c171fc55f274a8f3097ed"
PACKAGE = "FSharp.Core.10.1.400.nupkg"
EXPECTED = "873cd56a60c7516c9173b8d975752be7bb7076a93abd4323f2c201d52bc6b9a7"
CURL = ["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL", "--retry", "2"]


def fetch(archive):
    # Anonymous read access to this public bottle. Keep the registry response
    # out of argument lists, logs and files. No local credentials are used.
    response = subprocess.check_output([
        *CURL, "--max-time", "30",
        "https://ghcr.io/token?service=ghcr.io&scope=repository:homebrew/core/dotnet:pull",
    ])
    token = json.loads(response)["token"]
    if not token or not token.isascii() or not token.isprintable():
        raise ValueError("Invalid registry response")
    subprocess.run([
        *CURL, "--max-time", "600", "--header", "@-", "--output", archive,
        "https://ghcr.io/v2/homebrew/core/dotnet/blobs/sha256:" + BOTTLE,
    ], input=f"Authorization: Bearer {token}\n".encode("ascii"), check=True)


def package(archive):
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != BOTTLE:
            raise ValueError("Incorrect Homebrew SDK bottle")
    with tarfile.open(archive, "r:gz") as tar:
        for item in tar:
            if item.isfile() and item.name.endswith("/FSharp/library-packs/" + PACKAGE):
                with tar.extractfile(item) as file:
                    return file.read()
    raise ValueError("Pinned package absent from bottle")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--fetch", action="store_true", help="Download the public 10.0.400 bottle")
    choice.add_argument("--package", type=Path, help="Use the original .nupkg from a local installation")
    args = parser.parse_args()
    dest = Path(__file__).resolve().parent / "feed" / PACKAGE
    if dest.exists():
        raw = dest.read_bytes()
    elif args.package:
        raw = args.package.read_bytes()
    else:
        with TemporaryDirectory() as folder:
            archive = Path(folder) / "dotnet.tar.gz"
            fetch(archive)
            raw = package(archive)
    if hashlib.sha256(raw).hexdigest() != EXPECTED:
        raise ValueError("Unexpected FSharp.Core 10.1.400 package contents")
    if not dest.exists():
        with dest.open("xb") as handle:
            handle.write(raw)
    print(PACKAGE, EXPECTED)


if __name__ == "__main__":
    main()
