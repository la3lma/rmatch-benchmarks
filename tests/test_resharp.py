from collections import Counter
from unittest import TestCase

from tools.occasional.resharp import build, casing, compare, fixtures, run


class Contracts(TestCase):
    def test_input_identity(self):
        reference = run.reference()
        self.assertEqual(tuple(sorted(reference)), fixtures.CASES)
        self.assertEqual(reference["sherlock-casing"]["hits"], 102)
        self.assertEqual(reference["sherlock-casing"]["patterns"], 32)
        self.assertEqual(run.route("rust-structure-full"), ("overlap", "single"))
        self.assertEqual(run.route("wuthering-10k"), ("group", "batchfast"))

    def test_casing_order(self):
        versions = list(build.RUNTIMES)
        jobs = list(casing.schedule(versions))
        self.assertEqual(96, len(jobs))
        first = Counter()
        for left, right in zip(jobs[::2], jobs[1::2], strict=True):
            self.assertEqual(left[:2], right[:2])
            self.assertNotEqual(left[2], right[2])
            first[left[1:]] += 1
        self.assertEqual(first, Counter({(v, m): 6 for v in versions for m in casing.MODES}))
        for invalid in [[], ["latest"], ["11.0.1", "11.0.1"]]:
            with self.assertRaises(ValueError):
                list(casing.schedule(invalid))

    def test_union_changes_only_sherlock_casing(self):
        versions = list(build.RUNTIMES)
        single = list(run.schedule(False, versions))
        union = list(run.schedule(False, versions, "union"))
        self.assertEqual(single, list(run.schedule(False, versions, "single")))
        self.assertEqual(len(single), 200 * len(versions))
        for old, new in zip(single, union, strict=True):
            if old[0] == "sherlock-casing":
                self.assertEqual(old[2:4], ("driver", "single"))
                self.assertEqual(new, (*old[:3], "union", old[4]))
            else:
                self.assertEqual(new, old)
        with self.assertRaises(ValueError):
            list(run.schedule(False, versions, "auto"))

    def test_strategy_provenance_and_replay(self):
        specs = run.reference()
        versions = ["10.0.11", "11.0.1"]
        jobs = list(run.schedule(False, versions, "union"))
        hashes = {f"{k}/{p.stem}{ext}": "b"*64 for k, p in build.PROJECTS.items()
                  for ext in (".dll", ".runtimeconfig.json", ".deps.json")}
        head = dict(kind="meta", smoke=False, schedule=run.SCHEDULE, casing="union",
                    host="apple", processes=len(jobs), runtimes=versions, engine="resharp",
                    resharp_version=build.ENGINE, sdk=build.SDK, index_sha256=fixtures.INDEX_SHA256,
                    binaries={**build.ASSEMBLIES, **hashes}, suite_commit="a"*40, dirty=False,
                    summary="test", started_utc="2026-12-28T00:00:00+00:00")
        trials = []
        for name, block, driver, mode, version in jobs:
            spec = specs[name]
            trials.append(dict(kind="trial", workload=name, block=block, driver=driver, mode=mode,
                               engine="resharp", resharp_version=build.ENGINE, dotnet_version=version,
                               hits=spec["hits"], patterns=spec["patterns"], units=spec["utf16"],
                               spans=spec["spans"], registration_ns=100, elapsed_ns=13000,
                               times_ns=[1000]*12, us=1.0))
        end = dict(kind="complete", host="apple", processes=len(jobs))
        records = [head, *trials, end]
        self.assertEqual({row[-1] for row in run.reduce_records(records, specs)}, {"union"})
        self.assertEqual({r["casing"] for r in compare.compare(records, versions[0])}, {"union"})

        # Restoring either the single label or a single route in isolation must fail.
        unlabelled = {k: v for k, v in head.items() if k != "casing"}
        legacy = dict(unlabelled, schedule=run.HISTORICAL)
        for bad in (unlabelled, legacy, dict(head, casing="single"), dict(head, casing="auto"),
                    dict(head, schedule=run.HISTORICAL)):
            with self.assertRaises(ValueError):
                run.reduce_records([bad, *trials, end], specs)
        for name, mode in (("sherlock-casing", "single"), ("sherlock-space", "union")):
            i = next(i for i, row in enumerate(trials) if row["workload"] == name)
            bad = trials.copy()
            bad[i] = dict(bad[i], mode=mode)
            with self.assertRaisesRegex(ValueError, "driver or mode"):
                run.reduce_records([head, *bad, end], specs)

        original = [dict(r, mode="single") if r["workload"] == "sherlock-casing" else r
                    for r in trials]
        old_rows = run.reduce_records([legacy, *original, end], specs)
        new_rows = run.reduce_records([dict(head, casing="single"), *original, end], specs)
        self.assertEqual(new_rows, [(*row, "single") for row in old_rows])
