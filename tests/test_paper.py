"""Offline contracts for the paper fixtures and the adapters' replay protocol."""
from collections import Counter
from contextlib import chdir
from hashlib import sha256
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from tools.paper import prepare, run


PINS = json.loads((prepare.HERE / "cases.json").read_bytes())
CASES = {row["case"]: row for row in PINS["cases"]}


class PaperCases(TestCase):
    def test_population_and_models(self):
        self.assertEqual(PINS["artifact"], prepare.ARCHIVE)
        self.assertEqual(PINS["upstream"], prepare.UPSTREAM)
        self.assertEqual(len(CASES), 41)
        self.assertEqual(Counter((r["stage"], r["model"]) for r in PINS["cases"]), {
            (1, "count"): 10,
            (2, "count"): 4, (2, "count-spans"): 4,
            (3, "count"): 3,
            (4, "count"): 1, (4, "count-spans"): 5,
            (5, "count-spans"): 14,
        })
        # The baseline-only preparation and run.py both rely on this prefix.
        self.assertEqual([name.split("/")[0] for name in CASES], ["curated"] * 27 + ["resharp"] * 14)
        for name, case in CASES.items():
            with self.subTest(case=name):
                family, group, _ = name.split("/")
                self.assertIn(group, prepare.GROUPS[case["stage"] - 1])
                definition = PINS["sources"][f"definitions/{family}/{group}.toml"]
                self.assertIn("artifact", definition)
                if family == "curated":
                    self.assertIn("upstream", definition)
                self.assertEqual(set(case["expected"]), {"rust", "resharp"})

    def test_literal_groups_and_flags(self):
        patterns = {
            "en": "Sherlock Holmes|John Watson|Irene Adler|Inspector Lestrade|Professor Moriarty",
            "ru": "Шерлок Холмс|Джон Уотсон|Ирен Адлер|инспектор Лестрейд|профессор Мориарти",
            "zh": "夏洛克·福尔摩斯|约翰华生|阿德勒|雷斯垂德|莫里亚蒂教授",
        }
        for language, alternatives in patterns.items():
            source = PINS["sources"][f"haystacks/opensubtitles/{language}-sampled.txt"]
            for group, expression in (("01-literal", alternatives.split("|")[0]),
                                      ("02-literal-alternate", alternatives)):
                for insensitive in ([False] if language == "zh" else [False, True]):
                    prefix = "sherlock-casei" if insensitive else "sherlock"
                    name = f"curated/{group}/{prefix}-{language}"
                    with self.subTest(case=name):
                        case = CASES[name]
                        self.assertEqual(case["stage"], 1)
                        self.assertEqual(case["input_sha256"], source["artifact"])
                        self.assertEqual(case["input_sha256"], source["upstream"])
                        self.assertEqual(case["pattern_sha256"], sha256(expression.encode()).hexdigest())
                        self.assertEqual(case["ignore_case"], insensitive)
                        self.assertEqual(case["unicode"], language != "en")

    def test_only_two_explicit_native_routes(self):
        routes = {
            "curated/01-literal/sherlock-zh": "wide",
            "curated/02-literal-alternate/sherlock-en": "literals",
        }
        for name, case in CASES.items():
            with self.subTest(case=name):
                self.assertEqual(case["jni"], routes.get(name, "java"))
                expected = [("rust", ""), ("resharp", ""), ("java", "21"), ("java", "27")]
                if name in routes:
                    expected += [("jni", "21"), ("jni", "27")]
                self.assertCountEqual(run.arms(case), expected)


class PaperFixtures(TestCase):
    def test_repeated_slice_preserves_line_endings(self):
        source = b"skip\nfirst\r\nsecond\nlast"
        rule = {"regex": "x", "haystack": {"path": "text", "line-start": 1, "line-end": 3, "repeat": 2}}
        self.assertEqual(prepare.transform(rule, {"haystacks/text": source}.__getitem__),
                         (b"x", b"first\r\nsecond\nfirst\r\nsecond\n"))
        self.assertEqual(prepare.lines(source, 2, None), b"second\nlast")
        self.assertEqual(prepare.lines(source, 2, 2), b"")

    def test_literal_dictionary_refuses_unescaped_operators(self):
        rule = {"regex": {"path": "words", "literal": True, "per-line": "alternate"}, "haystack": "a\n"}
        self.assertEqual(prepare.transform(rule, lambda _: b"a\nb\n"), (b"(?:a)|(?:b)", b"a\n"))
        with self.assertRaises(ValueError):
            prepare.transform(rule, lambda _: b"a\nx.*\n")

    def test_fixture_authenticates_bytes_pattern_and_flags(self):
        case = CASES["curated/14-quadratic/1x"]
        # This frozen fixture is small enough to reconstruct exactly without a download.
        data = b"A" * 100
        pattern = b".*[^A-Z]|[A-Z]"
        flags = b"curated/14-quadratic/1x\ncount\n0\n0\njava\n"
        with TemporaryDirectory() as temp, chdir(temp):
            folder = Path("data") / case["case"]
            folder.mkdir(parents=True)
            files = {"input.txt": data, "pattern.txt": pattern, "case.txt": flags}
            for name, raw in files.items():
                (folder / name).write_bytes(raw)
            self.assertEqual(run.fixture(case), (folder, data))
            with self.assertRaises(ValueError):
                run.fixture(dict(case, bytes=len(data) + 1))
            for name, changed in (("input.txt", b"B" + data[1:]),
                                  ("pattern.txt", pattern.replace(b".", b"A")),
                                  ("case.txt", flags.replace(b"java", b"wide"))):
                with self.subTest(file=name):
                    (folder / name).write_bytes(changed)
                    with self.assertRaises(ValueError):
                        run.fixture(case)
                    (folder / name).write_bytes(files[name])


def packet(spans, *, answer, entries=0, warm=2, samples="20,10,30"):
    head = f"OK\t{entries}\t{warm}\t15\t{answer}\t{samples}\n"
    return (head + "".join(f"{start}\t{end}\n" for start, end in spans)).encode("ascii")


class PaperProtocol(TestCase):
    def test_replay_normalizes_offsets_but_preserves_native_lengths(self):
        # Non-BMP characters occur both inside matches and in a skipped gap.
        data = "é😀𝄞猫xΩ🙂".encode()
        encoded = [(2, 6), (10, 13), (13, 14), (16, 20)]
        utf16 = [(1, 3), (5, 6), (6, 7), (8, 10)]
        digest = sha256(b"2:6\n10:13\n13:14\n16:20\n").hexdigest()
        for engine in ("rust", "resharp", "java", "jni"):
            with self.subTest(engine=engine):
                spans, length = (encoded, 12) if engine == "rust" else (utf16, 6)
                entries = 6 if engine == "jni" else 0
                result = run.decode(data, packet(spans, entries=entries, answer=length), engine)
                self.assertEqual(result["spans"], digest)
                self.assertEqual(result["length"], length)
                self.assertEqual(result["hits"], 4)
                self.assertEqual(result["times_ns"], [20, 10, 30])
                self.assertEqual(result["median_ns"], 20)
                self.assertEqual(result["native_scans"], entries)

    def test_native_scan_count_includes_warmup_and_replay_even_on_a_miss(self):
        # Two warmups + three samples + one replay.
        value = run.decode(b"abc", packet([], answer=0, entries=6), "jni")
        self.assertEqual(value["spans"], sha256(b"").hexdigest())
        self.assertEqual(value["hits"], 0)
        for engine, entries in (("jni", 0), ("jni", 5), ("jni", 7),
                                ("java", 1), ("rust", 1), ("resharp", 1)):
            with self.subTest(engine=engine, entries=entries), self.assertRaises(ValueError):
                run.decode(b"abc", packet([], answer=0, entries=entries), engine)

    def test_rejects_invalid_spans(self):
        for spans in ([(-1, 1)], [(1, 1)], [(2, 1)], [(0, 4)], [(0, 2), (1, 3)], [(2, 3), (0, 1)]):
            for engine in ("rust", "java"):
                with self.subTest(spans=spans, engine=engine), self.assertRaises(ValueError):
                    run.decode(b"abc", packet(spans, answer=len(spans)), engine)
        for spans in ([(0, 1)], [(1, 2)]):
            with self.subTest(split_surrogate=spans), self.assertRaises(ValueError):
                run.decode("🙂".encode(), packet(spans, answer=1), "resharp")

    def test_rejects_invalid_sample_data(self):
        for fields in (dict(warm=0), dict(warm=100001), dict(samples=""), dict(samples="0,0"),
                       dict(samples="10,-1,20"), dict(samples="1," * 100000 + "1")):
            with self.subTest(warm=fields.get("warm"), size=len(fields.get("samples", ""))):
                with self.assertRaises(ValueError):
                    run.decode(b"x", packet([], answer=0, **fields), "rust")

    def test_trial_distinguishes_inconsistent_replay_from_expected_answer_mismatch(self):
        # No binary is invoked. A supplied answer must agree with replay before
        # the trial can be classified against the artifact's expected answer.
        for name, answer in (("curated/01-literal/sherlock-en", 1), ("curated/08-words/all-english", 3)):
            case = CASES[name]
            with self.subTest(case=name), patch.object(run, "fixture", return_value=(Path("."), b"abc")), \
                    patch.object(run.subprocess, "run") as execute:
                execute.return_value = CompletedProcess([], 0, stdout=packet([(0, 3)], answer=answer))
                trial = run.run_one(case, "rust", "", 0, 0, {}, True)
                self.assertEqual(trial["status"], "mismatch")
                execute.return_value = CompletedProcess([], 0, stdout=packet([(0, 3)], answer=answer + 1))
                with self.assertRaises(ValueError):
                    run.run_one(case, "rust", "", 0, 0, {}, True)
