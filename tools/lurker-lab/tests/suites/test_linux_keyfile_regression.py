from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from lurker_lab.suites.storage_keyfile_regression import keyfile_arguments, prepare_binary_keyfiles


class LinuxBinaryKeyfileTests(unittest.TestCase):
    def test_only_the_original_binary_input_can_reach_its_assigned_action(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        case = Mock(work=directory)
        paths, snapshots = prepare_binary_keyfiles(case)
        case.check.assert_called_once_with('binary-keyfiles-private', True)
        original = paths['original.bin'].read_bytes()
        clone = paths['clone.bin']
        changed = paths['changed.bin'].read_bytes()
        self.assertEqual(original[:2], b'\x00\x0a')
        self.assertEqual(clone.read_bytes(), original)
        self.assertEqual(changed, b'\x01' + original[1:])

        argv = ['/usr/lib/lurker/bin/lurker', 'mount', '--type', 'luks', '/owned/image', '/owned/mount']
        expected = [*argv[:-2], '--key-file', str(clone), *argv[-2:]]
        self.assertEqual(keyfile_arguments(argv, case, 'open-write', (clone, snapshots['clone.bin'])), expected)
        with self.assertRaises(ValueError):
            keyfile_arguments(argv, case, 'create', (clone, snapshots['clone.bin']))
        clone.write_bytes(changed)
        with self.assertRaises(ValueError):
            keyfile_arguments(argv, case, 'open-write', (clone, snapshots['clone.bin']))
