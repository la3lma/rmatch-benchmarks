import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
import sys
import tempfile
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1] / 'tools' / 'jdk'
spec = importlib.util.spec_from_file_location('prepare_jdk', BASE/'fixtures'/'prepare.py')
prep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prep)


class JdkInputs(unittest.TestCase):
    def test_stale_class_rejected(self):
        with patch.object(sys, "path", [str(BASE)] + sys.path):
            spec = importlib.util.spec_from_file_location('check_classes', BASE/'verify.py')
            check = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(check)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'CompareRegex.class').touch()
            (root/'CompareRegex$Output.class').touch()
            check.classes(root)
            (root/'stale').mkdir()
            (root/'stale'/'Library.class').touch()
            with self.assertRaises(ValueError):
                check.classes(root)

    def test_oracle_preserves_every_rule_and_utf16_offset(self):
        text = '🐈aaa'.encode()
        self.assertEqual(prep.word_events(text, ['aa', 'a', 'aa']),
                         [(0,2,4),(0,3,5),(1,2,3),(1,3,4),(1,4,5),(2,2,4),(2,3,5)])

    def test_source_identities(self):
        manifest = json.loads((BASE/'fixtures'/'manifest.json').read_text())
        self.assertEqual(hashlib.sha256(Path(prep.__file__).read_bytes()).hexdigest(),
                         manifest['preparation_sha256'])
        for key, (url, pin) in prep.SOURCES.items():
            spec = manifest['sources'][key]
            self.assertEqual((url, pin), (spec['url'], spec['sha256']))
        self.assertEqual(manifest['cases']['gitleaks']['patterns'], 221)
        self.assertEqual(manifest['cases']['gitleaks']['count'], 14)
        self.assertEqual(manifest['cases']['wuthering-10k']['count'], 164429)
