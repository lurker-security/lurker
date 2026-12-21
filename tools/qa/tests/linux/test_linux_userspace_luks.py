from io import BytesIO
import os
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from linux.test_linux_luks1_profile import header
from linux.test_linux_luks2_profile import fixture_copy, fixture_metadata
from lurker_lab.suites.linux import linux_userspace_file as files
from lurker_lab.suites.linux import linux_userspace_veracrypt as vault


class LoginUserLuksTests(unittest.TestCase):
    def fixture(self, backend):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        recipe = files.linux_userspace_file_recipe('archlinux', 'ext4', backend)
        case = Mock(work=work, recipe=recipe, retained=[])
        identity = SimpleNamespace(uid=os.getuid(), sudo=str(work))
        with (patch.object(vault, 'installed_candidate', return_value='/installed/lurker'),
              patch.object(vault, 'userspace_directory', return_value=work / 'userspace'),
              patch.object(files, 'missing_luks_capability', return_value=None),
              patch.object(files, 'plain_tool'), patch.object(files, 'unrelated_account'),
              patch.object(files, 'root_path'), patch.object(files, 'administrator_python')):
            return files.UserspaceFile(case, SimpleNamespace(environment={}), identity, {})

    def test_worker_prerequisites_use_read_only_queries_on_x86_64(self):
        with (patch.object(files.platform, 'system', return_value='Linux'),
              patch.object(files.platform, 'machine', return_value='other') as machine,
              patch.object(files.os, 'sysconf', return_value=4096),
              patch.object(files.resource, 'getrlimit', return_value=(256 * 1024, 1024**2)) as limit,
              patch.object(files.ctypes, 'CDLL') as libc):
            self.assertEqual(files.missing_luks_capability(), 'x86-64-4k-pages')
            machine.return_value = 'x86_64'
            self.assertEqual(files.missing_luks_capability(), 'lockable-memory-260-kib')
            libc.assert_not_called()
            limit.return_value = (260 * 1024, 1024**2)
            libc.return_value.syscall.return_value = 2
            self.assertEqual(files.missing_luks_capability(), 'landlock-abi-3')
            number, request, size, flags = libc.return_value.syscall.call_args.args
            self.assertEqual((number, request, size.value, flags), (444, None, 0, 1))
            libc.return_value.syscall.return_value = 3
            libc.return_value.prctl.return_value = -1
            self.assertEqual(files.missing_luks_capability(), 'seccomp')
            libc.return_value.prctl.assert_called_once_with(21, 0, 0, 0, 0)
            libc.return_value.prctl.return_value = 0
            self.assertIsNone(files.missing_luks_capability())

    def write_profile(self, session, backend):
        with session.source.open('wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            if backend == 'luks1':
                stream.write(header('aes'))
            else:
                stream.write(fixture_copy(fixture_metadata()))
                stream.write(fixture_copy(fixture_metadata(), 16384))
            stream.truncate(512 * 1024**2)
        session.original = session.source_record()

    def test_fresh_profile_has_the_selected_version_and_decrypted_size(self):
        for backend, sector, mib in (('luks1', 512, 510), ('luks', 4096, 496)):
            with self.subTest(backend=backend):
                session = self.fixture(backend)
                self.write_profile(session, backend)
                self.assertEqual(session.luks_profile(), sector)
                self.assertEqual(session.provider.raw_bytes, mib * 1024**2)
                session.case.check.assert_called_once_with('created-luks-profile', True)
                self.write_profile(session, 'luks1' if backend == 'luks' else 'luks')
                with self.assertRaises(ValueError):
                    session.luks_profile()

    def test_replaced_source_must_fail_before_header_admission(self):
        session = self.fixture('luks')
        self.write_profile(session, 'luks')
        session.original['inode'] += 1
        with self.assertRaisesRegex(ValueError, 'changed before'):
            session.luks_profile()
        session.case.add_evidence.assert_not_called()

    def test_raw_extent_and_filesystem_block_size_match_the_luks_volume(self):
        session = self.fixture('luks')
        raw = session.case.work.resolve() / 'raw'
        raw.mkdir()
        volume = raw / 'volume'
        session.session = {'raw_directory': str(raw), 'raw_mount_id': 81}
        session.before = {'mount_namespace': 'test'}
        session.sector_bytes = 4096
        mount = {'mount_id': '81', 'filesystem': 'fuse.lurker-luks', 'source': 'lurker-luks',
                 'readonly': False, 'namespace': 'test', 'root': {'device': raw.stat().st_dev}}
        block = bytearray(1024)
        block[0x38:0x3a] = b'\x53\xef'
        block[0x68] = 1
        struct.pack_into('<I', block, 4, 1024)
        for log, extra, valid in ((2, 0, True), (0, 0, False), (2, 4096, False)):
            struct.pack_into('<I', block, 0x18, log)
            with volume.open('wb') as stream:
                stream.seek(1024)
                stream.write(block)
                stream.truncate(496 * 1024**2 + extra)
            info = f'flags: 0\nmnt_id: 81\nino: {volume.stat().st_ino}\n'.encode()
            with (self.subTest(log=log, extra=extra), patch.object(files, 'linux_mount_identity', return_value=mount),
                  patch.object(Path, 'open', return_value=BytesIO(info))):
                if valid:
                    self.assertEqual(session.filesystem()['block_bytes'], 4096)
                else:
                    with self.assertRaises(ValueError):
                        session.filesystem()

    def test_create_and_all_reopens_use_the_selected_cli_method_and_private_prompts(self):
        for backend, method in (('luks1', 'luks1'), ('luks', 'luks2')):
            with self.subTest(backend=backend):
                session = self.fixture(backend)
                self.write_profile(session, backend)
                case = session.case
                case.private_terminal_operation.return_value = {
                    'status': 'completed', 'exit': 0, 'protocol_valid': True,
                    'duration_ms': 1, 'published_log': 'private', 'argv': [],
                }
                session.observe = Mock(return_value='mount')
                session.filesystem = Mock(return_value={'filesystem': 'ext4'})
                session.released = Mock(return_value=True)
                session.access = Mock()
                with patch.object(files, 'execute_directory_payload') as payload:
                    session.exercise()
                self.assertEqual([call.args[1] for call in payload.call_args_list],
                                 ['write', 'namespace', 'append', 'verify'])
                calls = case.private_terminal_operation.call_args_list
                self.assertEqual([call.args[0] for call in calls], ['create', 'write', 'append', 'verify'])
                for index, call in enumerate(calls):
                    _, argv, _, environment, _, prompts, credentials = call.args
                    self.assertEqual(argv[1:6], ['mount' if index else 'create', '--method', method,
                                                  '--mode', 'unprivileged'])
                    self.assertEqual(prompts, ['Passphrase: '] if index else ['Passphrase: ', 'Confirm passphrase: '])
                    self.assertEqual(credentials, [calls[0].args[6][0]] * len(prompts))
                    self.assertNotIn(credentials[0].decode(), str((argv, environment)))
                self.assertEqual(case.command.call_count, 3)
                for call in case.command.call_args_list:
                    self.assertEqual(call.args[1][1:], ['unmount', '--method', method, '--mode', 'unprivileged',
                                                        str(session.target)])
