"""Verify that a worker-loss case admits only the original native session."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.bsd.bsd_worker_loss import bound_worker_session


class BSDWorkerLossTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.runtime = Path(root.name)
        self.vault = self.runtime / 'vault'
        self.target = self.runtime / 'target'
        self.record = {'source': str(self.vault), 'mountpoint': str(self.target), 'backend': 'cryfs', 'readonly': False,
                       'source_identity': {'device': 4, 'inode': 67}, 'process': {'pid': 109, 'birth': '1796986000:21'},
                       'supervisor': {'pid': 108, 'birth': '1796986000:20'}}

    def session(self, name, record):
        directory = self.runtime / name
        directory.mkdir(mode=0o700)
        for filename, value in (('session.json', record), ('backend-process.json', record['process'])):
            path = directory / filename
            path.write_text(json.dumps(value))
            path.chmod(0o600)
        return directory

    def binding(self, archived=None):
        return bound_worker_session(self.runtime, os.getuid(), self.vault, self.target, 'cryfs',
                                    self.record['source_identity'], archived=archived)

    def test_recovers_the_same_directory_identity_after_the_product_archives_it(self):
        original = self.session('session-108-123', self.record)
        before = self.binding()
        self.assertEqual(before['worker'], self.record['process'])
        original.rename(original.with_name('failed-' + original.name))
        self.assertEqual(self.binding(archived=original.name), before)

    def test_rejects_a_shared_target_with_a_different_ciphertext_directory(self):
        self.session('session-108-123', self.record | {'source': str(self.runtime / 'foreign')})
        with self.assertRaisesRegex(ValueError, 'exact backend session'):
            self.binding()

    def test_rejects_ambiguous_sessions_and_changed_backend_records(self):
        original = self.session('session-108-123', self.record)
        self.session('session-108-124', self.record)
        with self.assertRaisesRegex(ValueError, 'one original session'):
            self.binding()
        (original / 'backend-process.json').write_text(json.dumps(self.record['supervisor']))
        with self.assertRaisesRegex(ValueError, 'exact backend session'):
            self.binding()
