"""Use an empty directory and a private file for Mac release checks."""

import os
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos.macos_case_recovery import closed_image


class DetachedCaseTests(unittest.TestCase):
    def setUp(self):
        self.job = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.job / 'cases' / ('e'*64) / 'payload' / 'image.dmg'
        self.source.parent.mkdir(parents=True)
        self.mount = self.source.with_name('mnt')
        self.mount.mkdir(mode=0o700)
        self.source.touch(mode=0o600)
        self.run = self.enterContext(patch('subprocess.run', return_value=CompletedProcess([], 1, b'', b'')))

    def check(self):
        return closed_image(str(self.job), str(self.source), os.getuid(), '/usr/bin/sudo')

    def test_only_the_empty_preparation_can_release_the_option_case(self):
        self.source.unlink()
        self.mount.rename(self.mount.with_name('mount'))
        self.source = self.source.parent
        directory = self.source / 'source'
        directory.mkdir(mode=0o700)
        self.assertTrue(self.check())
        (directory / 'image').touch()
        with self.assertRaises(ValueError):
            self.check()
        (directory / 'image').unlink()
        directory.rmdir()
        directory.symlink_to(self.source / 'mount')
        with self.assertRaises(ValueError):
            self.check()
        self.run.assert_called_once()

    def test_original_file_has_no_references(self):
        self.assertTrue(self.check())
        self.assertEqual(self.run.call_args.args[0][-2:], ['+D', str(self.job)])
        self.run.return_value = CompletedProcess([], 0, b'open file', b'')
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_source_or_nonempty_mount_blocks_release(self):
        (self.mount/'data').touch()
        with self.assertRaises(ValueError):
            self.check()
        (self.mount/'data').unlink()
        (self.job/'copy').hardlink_to(self.source)
        with self.assertRaises(ValueError):
            self.check()
        self.run.assert_not_called()
