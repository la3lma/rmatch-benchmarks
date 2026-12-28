from collections import Counter
from unittest import TestCase

from tools.occasional.resharp import build, casing, fixtures, run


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
