from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.macos import FUSE_T_HELPER
from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.suites.macos import macos_directory_case as directory, macos_image_case
from lurker_lab.suites.macos.macos_directory_case import MacDirectoryLifecycle, macos_directory_recipe
from lurker_lab.suites.storage.payload_spec import storage_sources


class MacDirectoryCaseControls(unittest.TestCase):
    def admit_exfat(self, executable, *, bundled=True):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.case = Mock(work=work, recipe=macos_directory_recipe('cryfs'), retained=[])
        self.case.block.side_effect = CaseBlocked('missing helper')
        app = '/opt/srv/build/lurker/protected/macos-apps/' + '1' * 32 + '/Lurker.app/'
        member = 'Contents/Helpers/fuse-exfat-macfuse'
        self.driver = {'path': app + member, 'sha256': 'b' * 64}
        installed = {'path': app + 'Contents/MacOS/lurker', 'files': {member: {'mode': 0o755, 'sha256': 'b' * 64}}}
        if not bundled:
            installed['files'].clear()
        self.enterContext(patch.object(macos_image_case, 'installed_candidate', return_value=installed['path']))
        self.enterContext(patch.object(directory, 'prepare_storage_case_inputs'))
        self.enterContext(patch.object(directory, 'sha256_file', return_value='a' * 64))
        self.admin = self.enterContext(patch.object(directory, 'administrator_file',
            return_value=('/native/current-helper', 'c' * 64)))
        self.enterContext(patch.object(directory.os, 'access', side_effect=lambda path, mode: path == self.driver['path'] or executable))
        MacDirectoryLifecycle(self.case, SimpleNamespace(environment={}), {'installed': installed}, 'cryfs', None)

    def test_fuse_t_records_the_current_installer_link_target(self):
        self.admit_exfat(True)
        self.admin.assert_called_once_with(FUSE_T_HELPER)
        self.assertEqual(self.case.add_evidence.call_args.args[1]['backing'], self.driver)
        self.assertEqual(self.case.add_evidence.call_args.args[1]['fuse-t'],
                         {'path': '/native/current-helper', 'sha256': 'c' * 64})

    def test_unusable_fuse_t_blocks_before_backing_creation(self):
        with self.assertRaises(CaseBlocked):
            self.admit_exfat(False)
        self.assertEqual(self.case.block.call_args.args[1]['unavailable'], ['fuse-t'])
        self.case.operation.assert_not_called()

    def test_absent_exfat_tool_names_the_bundled_driver(self):
        with self.assertRaises(CaseBlocked):
            self.admit_exfat(True, bundled=False)
        self.assertEqual(self.case.block.call_args.args[1]['unavailable'], ['fuse-exfat-macfuse'])
        self.admin.assert_not_called()
        self.case.operation.assert_not_called()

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
            lifecycle.session_released = Mock(return_value=True)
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
