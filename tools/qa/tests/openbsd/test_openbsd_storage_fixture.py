import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.openbsd import openbsd_exchange_filesystem as exchange
from lurker_lab.suites.openbsd import openbsd_plain_ffs as backing
from lurker_lab.suites.openbsd.openbsd_preferences_observer import openbsd_preferences_paths
from lurker_lab.suites.openbsd import openbsd_storage_fixture as fixture
from lurker_lab.suites.openbsd.openbsd_plain_ffs import openbsd_plain_ffs_label, openbsd_plain_ntfs_daemon


class OpenBSDStorageAuthorityTests(unittest.TestCase):
    def test_mountpoints_fit_statfs_including_the_duplicate_destination(self):
        root = Path(fixture.OPENBSD_FIXTURE_BASE) / ('f' * 32)
        for point in ('mnt', 'source/dup'):
            self.assertLess(len(os.fsencode(root / point)), 90)

    def test_cryfs_source_and_target_fit_the_native_mount_table(self):
        for path in openbsd_preferences_paths("f" * 32):
            self.assertLess(len(os.fsencode(path)), 90)

    def test_exchange_filesystems_need_executable_format_and_mount_tools(self):
        for filesystem, tools in exchange.OPENBSD_EXCHANGE_TOOLS.items():
            for blocked in (None, *tools):
                with self.subTest(filesystem=filesystem, blocked=blocked):
                    case = Mock()
                    paths = {tool: Mock() for tool in tools}
                    for tool, path in paths.items():
                        path.stat.return_value.st_mode = 0o600 if tool == blocked else 0o700
                    with patch.object(exchange, 'root_path', side_effect=paths.__getitem__):
                        exchange.require_openbsd_exchange_tools(case, filesystem)
                    if blocked:
                        case.block.assert_called_once_with(
                            'setup', {'capability': 'native-openbsd-' + filesystem + '-tools', 'path': blocked})
                    else:
                        case.block.assert_not_called()

    def test_plain_ffs_reopen_requires_its_confirmed_reboot_authority(self):
        request = {'schema': 1, 'action': 'reopen', 'transaction': 'a' * 32, 'lock': {}}
        with (patch('platform.system', return_value='OpenBSD'),
              patch('platform.machine', return_value='amd64'),
              patch.object(backing, 'guard_owner', side_effect=ValueError('boot not confirmed')) as guard,
              patch.object(backing, 'root_directory') as native_work):
            for filesystem, allowed in (('ufs2', False), ('ufs1', True), ('ntfs', True)):
                with self.subTest(filesystem=filesystem), self.assertRaisesRegex(ValueError, 'fixed native fixture action'):
                    backing.openbsd_plain_ffs_operation(request, filesystem=filesystem, allow_reboot=allowed)
            guard.assert_not_called()
            with self.assertRaisesRegex(ValueError, 'boot not confirmed'):
                backing.openbsd_plain_ffs_operation(request, allow_reboot=True)
            guard.assert_called_once_with({}, allow_confirmed_reboot=True)
            native_work.assert_not_called()

    def test_plain_ffs_reboot_authority_runs_as_an_isolated_program(self):
        program = backing.administrator_openbsd_plain_ffs_source(allow_reboot=True)
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{}',
                                capture_output=True, check=False, timeout=10)
        self.assertEqual((result.returncode, result.stderr), (1, b''))
        self.assertEqual(json.loads(result.stdout)['status'], 'refused')

    def test_authority_rejects_malformed_request_with_no_package_imports(self):
        program = fixture.administrator_openbsd_fixture_source(configured_close=True)
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{"schema":1,"schema":2}',
                                capture_output=True, check=False, timeout=10)
        self.assertEqual((result.returncode, result.stderr), (1, b''))
        self.assertEqual(json.loads(result.stdout), {'schema': 1, 'state': 'refused', 'error_type': 'ValueError'})

    def test_plain_ffs_partition_stays_within_its_original_vnode(self):
        header = '# /dev/rvnd0c:\nbytes/sector: 512\n16 partitions:\n'
        whole = '  c: 131072 0 unused\n'
        data = '  a: 131008 64 4.2BSD 2048 16384 1\n'
        self.assertEqual(openbsd_plain_ffs_label('vnd0', header + whole, partitioned=False), header + whole)
        ready = header + data + whole
        self.assertEqual(openbsd_plain_ffs_label('vnd0', ready, partitioned=True), ready)
        for bad in (ready.replace('vnd0', 'vnd1'), ready.replace(' 64 ', ' 0 '),
                    ready.replace('131072', '131073'), ready + '  b: 64 0 swap\n'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                openbsd_plain_ffs_label('vnd0', bad, partitioned=True)

    def test_plain_ntfs_writer_must_hold_the_original_vnode_and_mount(self):
        block, mount = '/dev/vnd0c', '/private/backing'
        options = 'rw,uid=1300,gid=1300,umask=077'
        heading = 'USER CMD PID FD MOUNT INUM MODE R/W SZ|DV NAME\n'
        writer = 'root ntfs-3g 8811 3 / 648102 brw-r----- rw vnd0c /dev/vnd0c\n'
        command = f'0 /usr/local/bin/ntfs-3g -o {options} {block} {mount}\n'
        native = Mock(side_effect=[heading + writer, command])
        self.assertEqual(openbsd_plain_ntfs_daemon(block, mount, options, native), 8811)
        native.assert_called_with(['/bin/ps', '-ww', '-p', '8811', '-o', 'uid=,args='])
        for rows, argv in ((heading + writer + writer, command),
                           (heading + writer.replace('rw', 'r'), command),
                           (heading + writer, command.replace(mount, '/private/other'))):
            with self.subTest(rows=rows, argv=argv), self.assertRaises(ValueError):
                openbsd_plain_ntfs_daemon(block, mount, options, Mock(side_effect=[rows, argv]))


class OpenBSDStorageFixtureTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.owner = {'uid': os.getuid(), 'boot': '123'}
        self.request = {'schema': 1, 'transaction': 'a' * 32, 'lock': self.owner}
        self.enterContext(patch.object(fixture, 'OPENBSD_FIXTURE_BASE', str(root / 'fixtures')))
        self.enterContext(patch.object(fixture, 'guard_owner', side_effect=lambda owner: owner))
        self.enterContext(patch.object(fixture, 'root_path', side_effect=lambda path, *args, **kwargs: Path(path)))
        self.enterContext(patch.object(fixture, 'save_record', side_effect=atomic_json))

        def directory(path, mode=0o700):
            path.mkdir(mode=mode, exist_ok=True)
            path.chmod(mode)
            return path

        self.directory = self.enterContext(patch.object(fixture, 'root_directory', side_effect=directory))
        self.release = self.enterContext(patch.object(fixture, 'openbsd_crypto_released', return_value={
            'kernel_vnodes': 0, 'kernel_softraid': 0, 'process_references': 0}))
        self.mount = {'mountpoint': str(root / 'mount')}
        self.chain = {'crypto': {'disk': 'sd2'}, 'vnode': {'unit': 'vnd0'}, 'ffs': {'id': 'original'}, 'mount': self.mount}
        self.observe = self.enterContext(patch.object(fixture, 'observe_openbsd_crypto_chain', return_value=self.chain))

    def action(self, action, *, configured=True, **extra):
        return fixture.openbsd_fixture_operation(self.request | {'action': action} | extra, configured_close=configured)

    def create(self):
        claim = self.action('prepare')['claim']
        path = Path(claim['image'])
        with path.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.truncate(536870912)
        return path

    def test_ffs1_fixture_keeps_its_original_format_and_refuses_ffs2_authority(self):
        def action(name, **fields):
            return fixture.openbsd_fixture_operation(self.request | {'action': name} | fields, filesystem='ufs1')

        claim = action('prepare')['claim']
        self.assertEqual(claim['filesystem'], 'ufs1')
        with self.assertRaisesRegex(ValueError, 'original owner, path, or state'):
            self.action('inspect', configured=False)
        with self.assertRaisesRegex(ValueError, 'assigned native filesystem'):
            fixture.administrator_openbsd_fixture_source(filesystem='ufs1', configured_close=True)
        image = Path(claim['image'])
        with image.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.truncate(536870912)
        action('bind-source')
        action('observe-open-write', expected_mount=self.mount)
        self.assertEqual(self.observe.call_args.args[0]['filesystem'], 'ufs1')
        self.assertEqual(action('observe-payload', expected_mount=self.mount), self.chain)

    def test_protected_source_and_ordered_native_reopens(self):
        image = self.create()
        self.assertEqual(image.parent.stat().st_mode & 0o777, 0o755)
        with self.assertRaisesRegex(ValueError, 'original owner, path, or state'):
            self.action('inspect', configured=False)
        with self.assertRaisesRegex(ValueError, 'phase order'):
            self.action('observe-open-write', expected_mount=self.mount)
        self.action('bind-source')
        for index, phase in enumerate(('write', 'append', 'verify'), start=1):
            opened = self.action('observe-open-' + phase, expected_mount=self.mount)
            self.assertEqual(opened['state']['current_chain'], self.chain)
            self.assertEqual(self.action('observe-payload', expected_mount=self.mount), self.chain)
            with self.assertRaisesRegex(ValueError, 'phase order'):
                self.action('retire')
            closed = self.action('observe-close-' + phase)
            self.assertEqual((closed['state']['status'], closed['state']['next_phase']), ('closed', index))
            self.assertEqual(self.release.call_args.args[1], self.chain)
        self.assertEqual(self.action('retire')['state']['status'], 'retired')
        self.assertFalse(image.exists())

    def test_failed_release_preserves_original_fixture_and_prevents_retry(self):
        image = self.create()
        self.action('bind-source')
        self.action('observe-open-write', expected_mount=self.mount)
        self.release.side_effect = ValueError('native reference remains')
        with self.assertRaisesRegex(ValueError, 'native reference remains'):
            self.action('observe-close-write')
        self.assertEqual(self.action('inspect')['state']['pending_action'], 'observe-close-write')
        with self.assertRaisesRegex(ValueError, 'uncertain operation'):
            self.action('retire')
        self.assertTrue(image.exists())
