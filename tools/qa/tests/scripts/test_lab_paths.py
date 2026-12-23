import importlib.util
import os
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location('lab_paths', Path(__file__).parents[2] / 'cases/lab_paths.py')
PATHS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PATHS)


class LabPathTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(PATHS, 'BASE', root))
        self.work = root / 'workspace'
        self.work.mkdir(mode=0o700)

    def test_login_cases_and_reports_are_separate(self):
        self.assertEqual(PATHS.fixture_parent(), self.work / 'test')
        self.assertEqual(PATHS.workspace('results'), self.work / 'results')
        with self.assertRaises(ValueError):
            PATHS.protected()
        with patch.object(os, 'geteuid', return_value=0), self.assertRaises(ValueError):
            PATHS.workspace()

    def test_reject_shared_parents_and_symlinks(self):
        (self.work / 'test').symlink_to(self.work)
        with self.assertRaises(ValueError):
            PATHS.fixture_parent()
        self.work.chmod(0o755)
        with self.assertRaises(ValueError):
            PATHS.workspace('results')
        self.assertFalse((self.work / 'results').exists())

    def test_standalone_receipt_is_private_and_cannot_replace_existing_evidence(self):
        name = 'run-1/gentoo/features/control.json'
        report = PATHS.publish_json(name, dict(status='PASS'))
        self.assertEqual(report, self.work / 'results' / name)
        self.assertEqual(report.stat().st_mode, 0o100600)
        with self.assertRaises(FileExistsError):
            PATHS.publish_json(name, dict(status='FAIL'))
        self.assertEqual(json.loads(report.read_text()), {'status': 'PASS'})
        self.assertFalse(report.with_suffix('.tmp').exists())
        for bad in ('/outside.json', 'other/../outside.json'):
            with self.assertRaises(ValueError):
                PATHS.publish_json(bad, {})

    def test_gentoo_receipts_cannot_escape_the_host_results(self):
        spec = importlib.util.spec_from_file_location('features', Path(PATHS.__file__).with_name('test-gentoo-native-fresh.py'))
        features = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(features)
        base = self.work / 'results'
        with patch.dict(os.environ, clear=True):
            path = features.feature_directory(base)
            self.assertEqual(path.parts[1:], ('gentoo', 'features'))
            self.assertEqual(Path(os.environ['LURKER_FEATURE_RECEIPTS']), base / path)
            self.assertEqual(features.feature_directory(base), path)
            for bad in (base / '../gentoo/features', base / 'round/archlinux/features', self.work):
                os.environ['LURKER_FEATURE_RECEIPTS'] = str(bad)
                with self.assertRaises(ValueError):
                    features.feature_directory(base)
