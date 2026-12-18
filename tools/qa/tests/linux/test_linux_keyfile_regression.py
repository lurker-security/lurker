import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.storage import storage_keyfile_regression as keyfiles
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.storage_keyfile_regression import keyfile_arguments, prepare_binary_keyfiles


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

        argv = ['/usr/lib/lurker/bin/lurker', 'mount', '--method', 'luks2', '/owned/image', '/owned/mount']
        expected = [*argv[:-2], '--key-file', str(clone), *argv[-2:]]
        self.assertEqual(keyfile_arguments(argv, case, 'open-write', (clone, snapshots['clone.bin'])), expected)
        with self.assertRaises(ValueError):
            keyfile_arguments(argv, case, 'create', (clone, snapshots['clone.bin']))
        clone.write_bytes(changed)
        with self.assertRaises(ValueError):
            keyfile_arguments(argv, case, 'open-write', (clone, snapshots['clone.bin']))

    def test_freebsd_reference_check_runs_with_the_ciphertext_descriptor_closed(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        case = Mock(work=directory, recipe=keyfiles.freebsd_keyfile_regression_recipe(), retained=[])
        frontend = Mock(next_action=3, last_dispatched='close-write')
        fixture = Mock(case=case, identity=SimpleNamespace(host_id='freebsd', system='FreeBSD'), uncertain=False,
                       environment={}, state={'status': 'closed', 'next_phase': 1},
                       claim={'source_parent': str(directory), 'source_parent_identity': mount_root_metadata(directory.stat()),
                              'source': {}, 'image': str(directory / 'image'), 'mountpoint': '/owned/mount'})
        descriptors = []

        def digest(descriptor, source):
            descriptors.append(descriptor)
            return 'a' * 64

        def assert_descriptor_closed():
            self.assertTrue(descriptors)
            with self.assertRaises(OSError):
                os.fstat(descriptors[-1])

        def verify_closed(action):
            self.assertEqual(action, 'verify-closed')
            assert_descriptor_closed()
            return {'state': fixture.state | {'release': {'kernel_mds': 0, 'native_sessions': 0, 'process_references': 0}}}

        def invoke(*args, **kwargs):
            assert_descriptor_closed()
            return {'status': 'completed', 'exit': 1, 'diagnostics': {'no-key': True}}

        fixture.call.side_effect = verify_closed
        case.private_operation.side_effect = invoke
        with (patch('lurker_lab.suites.storage.storage_refusal_observation.storage_fixture_image_hash', side_effect=digest),
              patch.object(keyfiles, 'installed_package_unchanged', return_value={'bytes_match': True, 'admin_owned': True}),
              patch.object(keyfiles, 'keyfile_arguments', return_value=[]), patch.object(keyfiles, 'terminal_check')):
            keyfiles.observe_changed_keyfile(case, frontend, fixture, None)
        self.assertEqual(len(descriptors), 2)
        self.assertFalse(fixture.uncertain)
        case.check.assert_any_call('changed-keyfile-no-session', True)
        case.check.assert_any_call('changed-keyfile-ciphertext-stable', True)
        assert_descriptor_closed()
