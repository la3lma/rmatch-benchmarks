"""Offline checks for the paper survey's raw-to-public reduction."""
from collections import deque
import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from tools.paper import summarize


CASES = {c["case"]: c for c in json.loads((summarize.HERE / "cases.json").read_bytes())["cases"]}
QUADRATIC = [c for c in CASES.values() if c["stage"] == 3]
# Independent schedule for stage 3, in the order 1x, 2x, 10x before shuffling.
ORDER = [(2, 1, 0), (0, 2, 1), (0, 1, 2), (2, 0, 1), (1, 0, 2), (0, 2, 1)]
MEDIANS = (1000, 2000, 3000, 5000, 9000, 15000)


def series(cases, *, host="apple", commit="a" * 40, failure=None):
    """Synthetic processes for the complete quadratic stage or one isolated case."""
    for block, ns in enumerate(MEDIANS):
        for index in ORDER[block] if len(cases) > 1 else (0,):
            case = cases[index]
            lanes = deque([("resharp", ""), ("rust", "")])
            for jdk in ("21", "27"):
                lanes.append(("java", jdk))
                if case["jni"] != "java":
                    lanes.append(("jni", jdk))
            lanes.rotate(-index - block // 2)
            if block % 2:
                lanes.reverse()
            for order, (engine, jdk) in enumerate(lanes):
                row = {k: case[k] for k in ("case", "stage", "input_sha256", "pattern_sha256", "model", "bytes")}
                row.update(host=host, commit=commit, engine=engine, jdk=jdk, order=order, block=block,
                           smoke=False, warm_ms=200, measure_ms=400,
                           route=case["jni"] if engine == "jni" else engine)
                status = None
                if engine == "java" and not case["supported"]:
                    status = "unsupported"
                elif engine == "rust":
                    status = failure
                if status:
                    # Failed lanes are recorded once. Later blocks keep the original positions.
                    if block == 0:
                        yield dict(row, status=status)
                    continue
                # Weight the fastest process heavily so pooling samples would give a wrong answer.
                times = [ns] * 21 if block == 0 else [0, ns, ns + 1]
                answer = case["expected"]["rust" if engine == "rust" else "resharp"]
                yield dict(row, status="ok", times_ns=times, median_ns=ns, measured_scans=len(times),
                           warmup_scans=2, native_scans=len(times) + 3 if engine == "jni" else 0,
                           compile_ns=75000, answer=answer, length=answer, spans="b" * 64,
                           hits=answer if case["model"] == "count" else 1)


class PaperSummary(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write_rows(self, rows, host="apple", compressed=False):
        folder = self.root / host
        folder.mkdir(exist_ok=True)
        path = folder / ("stage3.jsonl.gz" if compressed else "stage3.jsonl")
        data = "".join(json.dumps(row) + "\n" for row in rows).encode()
        path.write_bytes(gzip.compress(data) if compressed else data)
        return path

    def reduce_one(self, case, rows):
        groups, _ = summarize.load_stage(self.write_rows(rows), "apple", [case])
        return list(summarize.collapse(case, "apple", groups))

    def test_six_process_medians_and_public_fields(self):
        apple = self.write_rows(series(QUADRATIC)).parent
        linux = self.write_rows(series(QUADRATIC, host="linux"), "linux", compressed=True).parent
        rows = list(summarize.report([apple, linux], [3]))
        self.assertEqual(len(rows), 2 * 3 * 4)
        for row in rows:
            self.assertEqual(set(row), set(summarize.HEADER))
            self.assertEqual((row["comparable"], row["blocks"]), ("yes", 6))
            self.assertEqual(float(row["median_us"]), 4.0)
            self.assertEqual(float(row["mb_s"]), row["bytes"] / 4)
            self.assertNotIn("times_ns", row)
            self.assertNotIn("spans", row)

    def test_schedule_missing_extra_or_reordered_process(self):
        rows = list(series(QUADRATIC))
        for changed in (rows[:-1], rows + rows[:1], [rows[1], rows[0], *rows[2:]]):
            with self.subTest(size=len(changed)), self.assertRaises(ValueError):
                summarize.load_stage(self.write_rows(changed), "apple", QUADRATIC)

    def test_rejects_bad_metadata_and_samples(self):
        rows = list(series(QUADRATIC))
        for field, value in (("host", "linux"), ("input_sha256", "0" * 64), ("smoke", True),
                             ("warm_ms", 0), ("commit", "c" * 40), ("route", "wide"),
                             ("median_ns", 1), ("measured_scans", 1), ("status", "unsupported")):
            changed = [rows[0], dict(rows[1], **{field: value}), *rows[2:]]
            with self.subTest(field=field), self.assertRaises(ValueError):
                summarize.load_stage(self.write_rows(changed), "apple", QUADRATIC)

    def test_rejects_mixed_revisions_between_hosts(self):
        apple = self.write_rows(series(QUADRATIC)).parent
        linux = self.write_rows(series(QUADRATIC, host="linux", commit="c" * 40), "linux").parent
        with self.assertRaisesRegex(ValueError, "mixed revisions"):
            list(summarize.report([apple, linux], [3]))

    def test_equal_totals_with_different_locations_are_unranked(self):
        case = CASES["curated/01-literal/sherlock-en"]
        rows = list(series([case]))
        for row in rows:
            if row["engine"] == "rust":
                row["spans"] = "d" * 64
        results = self.reduce_one(case, rows)
        self.assertTrue(all(r["status"] == "ok" and r["median_us"] for r in results))
        self.assertEqual({r["comparable"] for r in results}, {"no"})
        # A change inside one engine's own repeat series invalidates the whole record.
        rows[0]["spans"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "inconsistent spans"):
            self.reduce_one(case, rows)

    def test_engine_specific_units_and_expected_answers(self):
        case = CASES["resharp/07-long-matches/skip-2"]
        rows = list(series([case]))
        self.assertNotEqual(case["expected"]["rust"], case["expected"]["resharp"])
        self.assertEqual({r["comparable"] for r in self.reduce_one(case, rows)}, {"yes"})
        for row in rows:
            if row["engine"] == "rust":
                row["answer"] -= 1
                row["length"] -= 1
        with self.assertRaisesRegex(ValueError, "artifact expectation"):
            self.reduce_one(case, rows)
        for row in rows:
            if row["engine"] == "rust":
                row["status"] = "mismatch"
        results = self.reduce_one(case, rows)
        self.assertEqual({r["comparable"] for r in results}, {"no"})
        self.assertTrue(any(r["status"] == "mismatch" and r["median_us"] for r in results))

    def test_failed_lanes_skip_later_blocks_and_never_score(self):
        for status in ("unsupported", "timeout", "error"):
            with self.subTest(status=status):
                case = CASES["curated/08-words/all-russian"] if status == "unsupported" else QUADRATIC[0]
                rows = list(series([case], failure=None if status == "unsupported" else status))
                results = self.reduce_one(case, rows)
                self.assertEqual({r["comparable"] for r in results}, {"no"})
                failed = [r for r in results if r["status"] == status]
                self.assertEqual(len(failed), 2 if status == "unsupported" else 1)
                for r in failed:
                    self.assertEqual((r["blocks"], r["median_us"], r["mb_s"], r["hits"]), (0, "", "", ""))
                next(r for r in rows if r["status"] == status)["times_ns"] = [1]
                with self.assertRaises(ValueError):
                    self.reduce_one(case, rows)

    def test_native_counter_includes_replay(self):
        case = CASES["curated/01-literal/sherlock-zh"]
        rows = list(series([case]))
        results = self.reduce_one(case, rows)
        self.assertEqual([r["route"] for r in results if r["engine"] == "jni"], ["wide", "wide"])
        next(r for r in rows if r["engine"] == "jni")["native_scans"] -= 1
        with self.assertRaisesRegex(ValueError, "native entry count"):
            self.reduce_one(case, rows)
