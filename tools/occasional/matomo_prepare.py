"""Prepare the fixed Matomo simultaneous-rule workload for the occasional suite.

Each prefix of patterns.txt is tested on the same C++ UA-Parser sample in file
order. Flattening all brand and model rules is a stress test. Matomo normally
routes through a brand before testing the models associated with that brand.
Only preparation needs PyYAML. No engine under test influences rule selection.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.request


MATOMO = "77e4a397321e1c2693ae9cbfb8263947d8c1503c"
UAP = "bc4494ccd1a7ff474d13b5c3e3cf37a6d2c72f52"
RAW = "https://raw.githubusercontent.com"
SOURCES = {
    "mob.yaml": {
        "url": f"{RAW}/matomo-org/device-detector/{MATOMO}/regexes/device/mobiles.yml",
        "sha256": "be3723ab56e9e53ac7dde997dda2027bb6e4f640cc5b6b6661319e7562126ac1",
    },
    "sample.txt": {
        "url": f"{RAW}/ua-parser/uap-cpp/{UAP}/benchmarks/useragents.txt",
        "sha256": "4d5bdec43638b2109443ef6f1f23b87348e4b20deb541de6a35aaf39fed76c72",
    },
}
HASHES = {
    "patterns.txt": "897df6d7d83d0da7692cb88fbed30d4070b731e7ec644b9a2b0277d87d93e160",
    "records.txt": SOURCES["sample.txt"]["sha256"],
}
SIZES = (100, 1000, 4999, 5000, 5001, 10000)
SEED = 20261223
# Parser/AbstractParser.php, matchUserAgent(). Keep the literal final hyphens.
PREFIX = "(?i)(?:^|[^A-Z0-9_-]|[^A-Z0-9-]_|sprd-|MZ-)(?:"
SCREENED_SHA256 = "c7c2e5f24f7254573e4eee27aae3cae4c16115001d5887b9392c32784ece9fc2"
POOL_SHA256 = "36813bc3076f1963a6bf67ef0339dca64c2354ea2fad897cbffe9663051bbe20"

# The pilot compiled each unwrapped, lexically screened rule in rmatch 71aba964
# and RE2/J 1.8. These zero-based ranks in the sorted 11,219-rule list failed
# that check. Freeze them even when a newer engine accepts more of the input.
EXCLUDED = frozenset({
    28, 157, 212, 289, 312, 336, 365, 421, 423, 424, 425, 426, 427, 428, 429, 450, 581, 593,
    617, 640, 741, 742, 1258, 1284, 1298, 1307, 1316, 1317, 1320, 1497, 1596, 2274, 2275, 2276,
    2277, 2278, 2279, 2280, 2281, 2282, 2356, 2357, 2358, 2524, 2541, 2549, 2554, 2560, 2570,
    2579, 2589, 2647, 2743, 2756, 2812, 2838, 2942, 2968, 2969, 2970, 3051, 3288, 3531, 3569,
    3603, 3610, 3611, 3806, 3910, 4019, 4115, 4116, 4171, 4194, 4198, 4199, 4259, 4309, 4310,
    4364, 4413, 4485, 4502, 4600, 4857, 4892, 5071, 5119, 5120, 5157, 5164, 5226, 5227, 5251,
    5252, 5284, 5321, 5322, 5323, 5324, 5325, 5463, 5634, 5635, 5800, 5806, 5894, 5944, 6058,
    6091, 6263, 6532, 6660, 6661, 6662, 6663, 6664, 6665, 6726, 6755, 6820, 7002, 7021, 7096,
    7122, 7204, 7373, 7459, 7460, 7461, 7462, 7463, 7476, 7478, 7493, 7494, 7655, 7656, 7707,
    7724, 7877, 7938, 8017, 8039, 8062, 8063, 8066, 8127, 8443, 8447, 8448, 8516, 8714, 8730,
    8735, 8949, 9152, 9174, 9175, 9197, 9198, 9214, 9281, 9283, 9320, 9321, 9322, 9323, 9324,
    9325, 9326, 9384, 9716, 9744, 9745, 9746, 9780, 9781, 9791, 9870, 9890, 9907, 9946, 9964,
    9965, 9966, 10008, 10009, 10061, 10244, 10245, 10251, 10252, 10253, 10264, 10310, 10350,
    10351, 10352, 10393, 10427, 10516, 10517, 10605, 10606, 10607, 10608, 10609, 10698, 10795,
    10796, 10842, 10855, 10858, 10917, 10981, 11005,
})


def _verify_bytes(data, digest, name):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Unexpected SHA-256 for {name}")


def _source(cache, name, fetch):
    path = cache / name
    source = SOURCES[name]
    if path.exists() or not fetch:
        data = path.read_bytes()
        _verify_bytes(data, source["sha256"], name)
        return data
    with urllib.request.urlopen(source["url"], timeout=60) as response:
        data = response.read(2 * 1024 * 1024)
    _verify_bytes(data, source["sha256"], name)
    cache.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as out:
        out.write(data)
    return data


def _screen(expressions):
    """Reproduce the pilot's lexical screen in Unicode code point order."""
    def variable(expr):
        # Ignore escaped punctuation and plain grouping markers.
        text = re.sub(r"\\[dDwWsS]", "[class]", expr)
        text = re.sub(r"\\.", "", text).replace("(?:", "(")
        return any(c in text for c in "[|+*?{.") and not re.search(r"\(\?[!=<]|\\[1-9]", expr)

    return sorted(filter(variable, set(expressions)))


def _shuffle(rules):
    """Reproduce Collections.shuffle(list, new java.util.Random(20261223))."""
    multiplier = 0x5DEECE66D
    mask = (1 << 48) - 1
    state = (SEED ^ multiplier) & mask
    for bound in range(len(rules), 1, -1):
        # Random.nextInt(bound) uses high bits for powers of two, otherwise
        # rejects the incomplete final bucket of the 31-bit sample space.
        while True:
            state = (state * multiplier + 11) & mask
            bits = state >> 17
            if (bound & (bound - 1)) == 0:
                index = (bound * bits) >> 31
                break
            index = bits % bound
            if bits - index + bound - 1 < 1 << 31:
                break
        rules[bound - 1], rules[index] = rules[index], rules[bound - 1]


def _lines(rules):
    return "".join(rule + "\n" for rule in rules).encode("utf-8")


def _patterns(data):
    try:
        import yaml
    except ImportError as error:
        raise RuntimeError("Install PyYAML to prepare the Matomo workload") from error

    brands = yaml.safe_load(data)
    expressions = [brand["regex"] for brand in brands.values()]
    expressions.extend(
        model["regex"] for brand in brands.values() for model in brand.get("models", [])
    )
    screened = _screen(expressions)
    _verify_bytes(_lines(screened), SCREENED_SHA256, "screened Matomo rules")
    pool = [rule for index, rule in enumerate(screened) if index not in EXCLUDED]
    _verify_bytes(_lines(pool), POOL_SHA256, "Matomo pilot pool")
    _shuffle(pool)
    return _lines(PREFIX + rule + ")" for rule in pool[:max(SIZES)])


def _manifest():
    return {
        "name": "matomo-v1",
        "patterns": max(SIZES),
        "records": 793,
        "sizes": list(SIZES),
        "hashes": HASHES,
        "seed": SEED,
        "sources": SOURCES,
        "screening": {
            "entries": 17302,
            "distinct": 17269,
            "screened": 11219,
            "excluded": len(EXCLUDED),
            "pool": 11002,
            "pool_sha256": POOL_SHA256,
        },
    }


def verify(data):
    """Check both the recipe and file bytes against the fixed workload."""
    manifest = json.loads((data / "manifest.json").read_bytes())
    if manifest != _manifest():
        raise ValueError("Unexpected Matomo manifest")
    for name, digest in HASHES.items():
        _verify_bytes((data / name).read_bytes(), digest, name)
    return manifest


def prepare(data, cache, *, fetch=False):
    if data.exists():
        return verify(data)
    rules = _patterns(_source(cache, "mob.yaml", fetch))
    records = _source(cache, "sample.txt", fetch)
    _verify_bytes(rules, HASHES["patterns.txt"], "patterns.txt")
    data.mkdir(parents=True, exist_ok=False)
    (data / "patterns.txt").write_bytes(rules)
    (data / "records.txt").write_bytes(records)
    (data / "manifest.json").write_text(
        json.dumps(_manifest(), sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    return verify(data)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path, help="Prepared workload directory")
    parser.add_argument("--cache", required=True, type=Path, help="Contains mob.yaml and sample.txt")
    parser.add_argument("--fetch", action="store_true", help="Download missing pinned inputs")
    args = parser.parse_args()
    print(json.dumps(prepare(args.data, args.cache, fetch=args.fetch), sort_keys=True))
