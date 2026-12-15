from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from lurker_lab.suites.macos.macos_directory_case import MacDirectoryLifecycle, macos_directory_recipe
from lurker_lab.suites.storage.payload_spec import storage_sources


class MacDirectoryCaseControls(unittest.TestCase):
    def test_m03_cases_bind_the_distinct_plain_backings_and_verified_inputs(self):
        for backend, filesystem in (('gocryptfs', 'ext4'), ('cryfs', 'exfat')):
            recipe = macos_directory_recipe(backend)
            self.assertEqual(recipe['key'].split('/')[2:6], [backend, filesystem, 'backing', 'file-backed-dir'])
            self.assertEqual(recipe['parameters']['inputs'], storage_sources())
            self.assertEqual(recipe['requires'][0].split('/')[1], 'B05')

    def test_unfinished_launch_intent_retains_backing_even_when_mount_is_currently_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            os_journal = root / 'backing-driver'
            os_journal.mkdir()
            (os_journal / 'intent.json').write_text('{}')
            lifecycle = object.__new__(MacDirectoryLifecycle)
            lifecycle.case = SimpleNamespace(work=root)
            lifecycle.mountpoint, lifecycle.backing = str(root / 'mount'), root / 'backing'
            lifecycle.mounts = Mock(return_value='')
            lifecycle.launch = None
            with self.assertRaisesRegex(ValueError, 'backing driver ownership is unresolved'):
                lifecycle.retire_backing('cleanup', cleanup=True)

    def test_unmount_refuses_backing_until_the_owned_plaintext_mount_closes(self):
        lifecycle = object.__new__(MacDirectoryLifecycle)
        lifecycle.mountpoint = '/case/payload/mount'
        lifecycle.mounts = Mock(return_value='file:///fixed on /case/payload/mount (fuse-t, local, fskit)')
        lifecycle.native = Mock()
        with self.assertRaisesRegex(ValueError, 'plaintext mount to be closed'):
            lifecycle.retire_backing('cleanup', cleanup=True)
        lifecycle.native.assert_not_called()
