"""Check the built RE# adapter with synthetic records and a known ID digest."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--runtime", required=True, help="Exact .NET runtime, for example 10.0.11")
    args = parser.parse_args()

    # Exercise the Matomo boundary, underscore and ampersand literals, a pair
    # of backslashes in a character class and two matches of the same rule.
    boundary = r"(?i)(?:^|[^A-Z0-9_-]|[^A-Z0-9-]_|sprd-|MZ-)(?:device_[1-3](?:[);/ ]|$))"
    rules = [boundary, r"(?i)^a_b&~$", r"^x[\\_]y$", r"(?i)^p[a-]q$"]
    # The last rule lives in a second batch and must retain its own ID.
    rules.extend([r"^never$"] * (128 - len(rules)))
    rules.append(boundary)
    records = ["a_B&~", "x_y", "p-q", "DEVICE_2; device_1/", r"x\y",
               "aXB&~", "x-device_3", "deviceX2", "device_4"]
    expected = b"1:2\n2:3\n3:4\n4:1\n4:129\n5:3\n"

    with TemporaryDirectory() as directory:
        data = Path(directory)
        for name, items in (("patterns", rules), ("records", records)):
            (data / (name + ".txt")).write_bytes(("\n".join(items) + "\n").encode("ascii"))
        result = subprocess.run(
            [args.dotnet, "exec", "--roll-forward", "Disable", "--fx-version", args.runtime,
             args.dll, data, str(len(rules)), str(len(records)), "2"],
            check=True, stdout=subprocess.PIPE, timeout=60,
        )
    row = json.loads(result.stdout)
    if (row["hits"] != expected.count(b"\n") or row["ids"] != hashlib.sha256(expected).hexdigest()
            or row["batches"] != 2 or len(row["times_ns"]) != 2):
        raise ValueError("RE# record-rule identity or batching mismatch")
    print("RE# Matomo adapter smoke test passed")


if __name__ == "__main__":
    main()
