"""Explicit checks for the occasional suite. No downloads, Java or Docker required."""

from contextlib import redirect_stderr, redirect_stdout
import csv
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import log_cases
import phases
import prepare
import run
import text_cases


class ContractChecks(unittest.TestCase):
    def test_utf16_and_overlapping_events(self):
        expected = b"1:2:5\n1:4:7\n2:3:5\n2:5:7\n"
        result = text_cases._oracle("😀ababa", ["aba", "ba"], False)
        self.assertEqual(result["spans"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(result["utf16"], 7)
        self.assertTrue(result["self_overlap"])

    def test_same_rule_same_end_ambiguous(self):
        with self.assertRaises(ValueError):
            text_cases._oracle("aab", ["a+b"], True)

    def test_java_rejects_wrong_ids_same_count(self):
        spec = dict(patterns=1, utf16=4, hits=2, spans="abc")
        metrics = dict(patterns=1, units=4, hits=2, spans="abc", times_ns=[10, 5, 8, 7])
        self.assertAlmostEqual(run.verify_java(metrics, spec, 1, 3), 0.000007)
        with self.assertRaises(ValueError):
            run.verify_java(dict(metrics, spans="xyz"), spec, 1, 3)
        with self.assertRaises(ValueError):
            run.verify_java(dict(metrics, times_ns=[1]), spec, 1, 3)

    def test_hs_unit_conversion(self):
        spec = dict(bytes=1000, patterns=3, hits=7)
        text = (
            "Hyperscan info: Version: 5.4.2 Features: AVX2 Mode: BLOCK\n"
            "Corpus size: 1000 bytes\nExpression count: 3\nMatches per iteration: 7\n"
            "T 0 Scan 0: 1 Mbit/sec\nT 0 Scan 1: 4 Mbit/sec\n"
            "T 0 Scan 2: 8 Mbit/sec\nT 0 Scan 3: 16 Mbit/sec\n"
        )
        self.assertEqual(run.parse_hs(text, spec, 1, 3), 1.0)
        for bad in [
            text.replace("Scan 2", "Scan 3"),
            text.replace("iteration: 7", "iteration: 6"),
            text.replace("T 0 Scan 1", "T 1 Scan 1"),
            text.replace("BLOCK", "STREAM"),
        ]:
            with self.assertRaises(ValueError):
                run.parse_hs(bad, spec, 1, 3)

    def test_own_container_only(self):
        with patch.object(run, "execute", side_effect=["d" * 64, "", ""]) as execute:
            run.interrupted_container("rmatch.occasional.id=example")
            self.assertEqual(execute.call_args_list[1].args[0][-1], "d" * 64)
            self.assertEqual(execute.call_args_list[0], execute.call_args_list[2])
        with patch.object(run, "execute", return_value="a" * 64 + "\n" + "b" * 64) as execute:
            with self.assertRaises(RuntimeError):
                run.interrupted_container("rmatch.occasional.id=example")
            self.assertEqual(execute.call_count, 1)

    def test_loghub_offline_and_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d)
            with self.assertRaises(FileNotFoundError):
                log_cases._source(cache, "LICENSE", log_cases.LICENSE, False)
            (cache / "LICENSE").write_text("changed")
            with self.assertRaises(ValueError):
                log_cases._source(cache, "LICENSE", log_cases.LICENSE, False)

    def test_independent_control_oracle_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            index = prepare.prepare(out, diagnostics=True)
            self.assertEqual(len(index), 3)
            for name, spec in index.items():
                folder = out / name
                run.check_inputs(folder, spec)
                self.assertEqual(spec["hits"], 8192)
                self.assertEqual(spec["bytes"], 8388608)
                # Matching control tokens end in _z, all decoys end in _x.
                self.assertEqual((folder / "corpus.bin").read_bytes().count(b"_z"), 8192)
                (folder / "patterns.tsv").write_bytes(b"")
                with self.assertRaises(ValueError):
                    run.check_inputs(folder, spec)

    def test_requires_explicit_selection(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                prepare.prepare(Path(d))


class PhaseChecks(unittest.TestCase):
    cli = ["--data", "inputs", "--out", "output", "--jar", "rmatch.jar"]

    def test_explicit_long_runs_only(self):
        default = run.parse_args(self.cli)
        self.assertEqual((default.phase_scans, default.warmups, default.repeats), ({}, 3, 9))
        preset = run.parse_args(self.cli + ["--phases"])
        self.assertEqual(preset.phase_scans, {"subtitles-zh": 1200, "sherlock-miss": 12000})
        for flags in (
            "--phase-scans 500",
            "--phases --phase-scans 500",
            "--phases --select wuthering-10k",
            "--phases --select customs --phase-scans 143",
            "--phases --warmups 3",
            "--phases --repeats 9",
            "--phases --hs-image example",
        ):
            with self.subTest(flags=flags), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    run.parse_args(self.cli + flags.split())

    def test_windows_are_one_based_and_nonoverlapping(self):
        t = [n * 1_000_000 for n in range(1, 145)]
        metrics = dict(registration_ns=500_000, times_ns=t)
        ms = {key: value / 1e6 for key, value in phases.durations(metrics).items()}
        self.assertEqual(ms, dict(
            setup=0.5,
            first=1,
            setup_plus_first=1.5,
            scans_4_12=8,
            first_12_total=78,
            setup_plus_12=78.5,
            scans_26_44=35,
            last_100=94.5,
            full_total=10440,
        ))

    def test_sums_precede_median_and_partial_groups_are_omitted(self):
        records = [
            dict(registration_ns=setup, times_ns=[first] + [1] * 143)
            for setup, first in [(40, 10), (10, 40), (20, 20)]
        ]
        settings = dict(forks=3, phase_scans={"test": 144})
        groups = {("test", "rmatch"): records, ("test", "re2j"): records[:2]}
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            phases.write(out, settings, groups)
            summary = self.rows(out, "phases.csv")
            self.assertEqual({r["engine"] for r in summary}, {"rmatch"})
            total = next(r for r in summary if r["phase"] == "setup_plus_first")
            self.assertEqual(float(total["median_ms"]), 50 / 1e6)
            self.assertEqual(float(total["min_ms"]), 40 / 1e6)
            self.assertEqual(float(total["max_ms"]), 50 / 1e6)
            self.assertEqual(len(self.rows(out, "phase-forks.csv")), 27)
            curve = self.rows(out, "curve.csv")
            self.assertEqual([int(r["scan"]) for r in curve], list(range(1, 145)))
            self.assertEqual(float(curve[0]["median_ms"]), 20 / 1e6)

    @staticmethod
    def rows(out, filename):
        with (out / filename).open(newline="") as f:
            return list(csv.DictReader(f))

    def test_replay_revalidates_the_whole_receipt_and_pins_the_plan(self):
        commands = []

        def execute(cmd, timeout):
            if "Measure" not in cmd:
                return "mock version"
            commands.append(cmd)
            return json.dumps(dict(
                patterns=2, units=1, hits=0, spans="abc", registration_ns=50,
                times_ns=list(range(1, 145)),
            ))

        with tempfile.TemporaryDirectory() as d, patch.object(run, "execute", execute):
            data = Path(d)
            out = data / "result"
            folder = data / "test"
            folder.mkdir()
            files = ["patterns.tsv", "patterns.hs", "corpus.bin"]
            for name in files:
                (folder / name).write_bytes(b"a")
            spec = dict(
                family="text", bytes=1, patterns=2, utf16=1, hits=0, spans="abc",
                self_overlap=False, hashes={name: run.sha(folder / name) for name in files},
            )
            run.save(data / "index.json", {"test": spec})
            jar = str(data / "engine.jar")
            Path(jar).write_bytes(b"mock")
            cli = [
                "--data", d, "--out", str(out), "--jar", jar, "--forks", "1",
                "--re2j", jar, "--re2j-max-rules", "1",
                "--phases", "--select", "test", "--phase-scans", "144",
            ]
            args = run.parse_args(cli)
            with redirect_stdout(io.StringIO()):
                run.run(args)
                run.run(args)
            self.assertEqual(len(commands), 1)
            self.assertEqual(commands[0][-4:-2], ["3", "141"])
            self.assertEqual(run.read(out / "excluded.json")[0]["engine"], "re2j")
            self.assertEqual(float(self.rows(out, "summary.csv")[0]["median_ms"]), 8 / 1e6)
            with self.assertRaisesRegex(ValueError, "Changed runtime"):
                run.run(run.parse_args(cli[:-1] + ["145"]))
            receipt = out / "receipts/test--rmatch-0.json"
            rec = run.read(receipt)
            metrics = rec["metrics"]
            for bad in (
                dict(times_ns=metrics["times_ns"][:-1]),
                dict(times_ns=metrics["times_ns"][:-1] + [0]),
                dict(registration_ns=-1),
                dict(spans="wrong"),
            ):
                run.save(receipt, dict(rec, metrics=dict(metrics, **bad)))
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    run.run(args)
                self.assertTrue(run.read(out / "failures.json"))
                for name in ["summary.csv", "phases.csv", "phase-forks.csv", "curve.csv"]:
                    self.assertEqual(self.rows(out, name), [])


if __name__ == "__main__":
    unittest.main()
