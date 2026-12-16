"""Input admission refusals before any mounted I/O; real pins run in VM controls."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import payload_expectations


class PayloadInputControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve()

    def fill(self):
        for name,record in payload_expectations('write').items():(self.root/name).write_bytes(b'x'*record['bytes'])

    def test_incomplete_inventory_is_refused(self):
        with self.assertRaisesRegex(ValueError,'inventory'):load_payload_inputs(str(self.root))

    def test_same_length_wrong_digest_is_refused(self):
        self.fill()
        with self.assertRaisesRegex(ValueError,'frozen identity'):load_payload_inputs(str(self.root))

    def test_symlink_and_hardlink_are_refused(self):
        self.fill();path=self.root/'bitcoin.pdf';path.unlink()
        other=self.root.parent/(self.root.name+'-public');other.write_bytes(b'public');self.addCleanup(other.unlink)
        path.symlink_to(other)
        with self.assertRaises(OSError):load_payload_inputs(str(self.root))
        path.unlink();os.link(other,path)
        with self.assertRaisesRegex(ValueError,'regular-file identity'):load_payload_inputs(str(self.root))

    def test_special_file_is_refused_without_blocking(self):
        self.fill();path=self.root/'bitcoin.pdf';path.unlink();os.mkfifo(path,0o600)
        with self.assertRaisesRegex(ValueError,'regular-file identity'):load_payload_inputs(str(self.root))

    def test_administrator_reader_is_refused(self):
        with patch('os.geteuid',return_value=0),self.assertRaisesRegex(ValueError,'login user'):
            load_payload_inputs(str(self.root))
