import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mount_probe import NativeMountProbe, compile_mount_probe, library_record


class MountProbeControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve();self.root.chmod(0o700)
        self.library=self.root/'probe.so';self.library.write_bytes(b'inert library boundary')
        self.library.chmod(0o600)
        self.fd=open_mount_directory(str(self.root));self.addCleanup(os.close,self.fd)
        self.value={'held_fsid':'0100000002000000','table_fsid':'0100000002000000','mountpoint':str(self.root),
                    'source':'/dev/owned','filesystem':'ffs','readonly':False}

    def probe(self,value=None,authority=None):
        probe=object.__new__(NativeMountProbe)
        probe.library=self.library;probe.original=library_record(self.library);probe.openbsd_authority=authority
        def native(fd,output,size):
            data=json.dumps(self.value if value is None else value).encode()
            ctypes.memmove(output,data+b'\0',len(data)+1)
            return 0
        probe.function=Mock(side_effect=native)
        return probe

    def test_positive_held_and_table_fsid_match_produces_a_native_identity(self):
        with patch('platform.system',return_value='FreeBSD'):
            value=self.probe().identity(str(self.root),self.fd)
        self.assertEqual(value['mount_id'],'fsid:0100000002000000')
        self.assertEqual(value['root'],mount_root_metadata(os.fstat(self.fd)))
        self.assertEqual(value['fsid_authority'],'descriptor')

    def test_regular_file_descriptor_requires_the_same_fsid_names_and_root_authority(self):
        path=self.root/'public-file';path.write_bytes(b'public fixture')
        fd=os.open(path,os.O_RDONLY | os.O_NOFOLLOW)
        try:
            with patch('platform.system',return_value='FreeBSD'):
                probe=self.probe()
                expected=probe.identity(str(self.root),self.fd)
                self.assertEqual(probe.same_mount(fd,expected)['root']['inode'],os.fstat(fd).st_ino)
                with self.assertRaisesRegex(ValueError,'different native mount'):
                    probe.same_mount(fd,expected|{'mount_id':'fsid:0200000002000000'})
            value=self.value|{'held_fsid':'0'*16,'table_fsid':'0'*16}
            authority={'schema':1,'system':'OpenBSD','fsid':'0100000002000000','root':mount_root_metadata(os.fstat(self.fd)),
                       **{name:value[name] for name in ('source','mountpoint','filesystem','readonly')}}
            with patch('platform.system',return_value='OpenBSD'):
                probe=self.probe(value,lambda path:authority)
                expected=probe.identity(str(self.root),self.fd)
                self.assertEqual(probe.same_mount(fd,expected)['root']['inode'],os.fstat(fd).st_ino)
        finally:os.close(fd)

    def test_mismatched_zero_malformed_or_nonexact_identity_cannot_authorize_io(self):
        for changed in ({'table_fsid':'0200000002000000'}, {'held_fsid':'0'*16,'table_fsid':'0'*16},
                        {'held_fsid':'not-hex'}, {'readonly':0}, {'mountpoint':'/'}, {'filesystem':''}):
            with patch('platform.system',return_value='FreeBSD'),self.assertRaises(ValueError):
                self.probe(self.value|changed).identity(str(self.root),self.fd)

    def test_dragonfly_redacted_fsid_requires_the_cached_native_device_match(self):
        number=os.fstat(self.fd).st_dev & 0xffffffff
        table=(number.to_bytes(4,sys.byteorder)+b'\x02\0\0\0').hex()
        value=self.value|{'held_fsid':'0'*16,'table_fsid':table}
        with patch('platform.system',return_value='DragonFly'):
            self.assertEqual(self.probe(value).identity(str(self.root),self.fd)['fsid_authority'],'cached-device-match')
            with self.assertRaisesRegex(ValueError,'positive native descriptor FSID'):
                self.probe(value|{'table_fsid':((number^1).to_bytes(4,sys.byteorder)+b'\x02\0\0\0').hex()}).identity(str(self.root),self.fd)

    def test_dragonfly_administrator_fsid_requires_the_same_open_file_and_native_mount(self):
        value = self.value | {'held_fsid': '0' * 16, 'table_fsid': '0' * 16}
        authority = {'schema': 1, 'system': 'DragonFly', 'fsid': '0100000002000000',
                     'root': mount_root_metadata(os.fstat(self.fd)),
                     **{name: value[name] for name in ('source', 'mountpoint', 'filesystem', 'readonly')}}
        with patch('platform.system', return_value='DragonFly'):
            probe = self.probe(value)
            probe.dragonfly_authority = Mock(return_value=authority)
            record = probe.identity(str(self.root), self.fd)
            self.assertEqual((record['fsid_authority'], record['mount_id']), ('administrator', 'fsid:' + authority['fsid']))
            probe.dragonfly_authority.assert_called_once_with(str(self.root))
            for mismatch in ({'system': 'OpenBSD'}, {'root': {}}, {'source': '/dev/foreign'}):
                probe.dragonfly_authority.return_value = authority | mismatch
                with self.assertRaisesRegex(ValueError, 'administrator FSID'):
                    probe.identity(str(self.root), self.fd)

    def test_openbsd_requires_positive_authority_bound_to_the_actual_held_inode_and_names(self):
        value=self.value|{'held_fsid':'0'*16,'table_fsid':'0'*16}
        authority={'schema':1,'system':'OpenBSD','fsid':'0100000002000000','root':mount_root_metadata(os.fstat(self.fd)),
                   **{name:value[name] for name in ('source','mountpoint','filesystem','readonly')}}
        with patch('platform.system',return_value='OpenBSD'):
            record=self.probe(value,lambda path:authority).identity(str(self.root),self.fd)
            self.assertEqual(record['fsid_authority'],'administrator')
            for altered in (authority|{'root':{}},authority|{'fsid':'0'*16},authority|{'readonly':0},authority|{'source':'/dev/foreign'}):
                with self.assertRaisesRegex(ValueError,'administrator FSID'):
                    self.probe(value,lambda path:altered).identity(str(self.root),self.fd)
            with self.assertRaisesRegex(ValueError,'positive native descriptor FSID'):
                self.probe(value).identity(str(self.root),self.fd)

    def test_changed_loaded_library_is_rejected_before_any_native_call(self):
        probe=self.probe()
        self.library.write_bytes(b'changed inert boundary')
        with self.assertRaisesRegex(ValueError,'library changed'):
            probe.identity(str(self.root),self.fd)
        probe.function.assert_not_called()

    def test_freebsd_binds_the_loaded_library_before_use(self):
        before = library_record(self.library, sync=True)
        loaded = before | {'ctime_ns': before['ctime_ns'] + 1}
        compiled = dict(system='FreeBSD', library=str(self.library), library_sha256=before['sha256'],
                        source_sha256=hashlib.sha256(b'source').hexdigest())
        module = 'lurker_lab.suites.storage.mount_probe.'
        with (patch('platform.system', return_value='FreeBSD'), patch('ctypes.CDLL'),
              patch(module + 'asset_bytes', return_value=b'source'), patch(module + 'library_record') as record):
            record.side_effect = [before.copy(), loaded, loaded, loaded | {'ctime_ns': loaded['ctime_ns'] + 1}]
            probe = NativeMountProbe(compiled)
            probe._check_runtime()
            with self.assertRaisesRegex(ValueError, 'library changed'):
                probe._check_runtime()
            for key in ('sha256', 'inode', 'mode', 'gid', 'mtime_ns', 'ctime_ns'):
                record.side_effect = [before.copy(), loaded | {key: 0}]
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'changed during load'):
                    NativeMountProbe(compiled)

    def test_linked_writable_hardlinked_or_public_build_library_is_rejected(self):
        self.library.chmod(0o666)
        with self.assertRaises(ValueError):library_record(self.library)
        self.library.chmod(0o600)
        link=self.root/'link';link.symlink_to(self.library)
        with self.assertRaises(ValueError):library_record(link)
        hard=self.root/'hard';os.link(self.library,hard)
        with self.assertRaises(ValueError):library_record(self.library)
        hard.unlink();self.root.chmod(0o755)
        with self.assertRaises(ValueError):library_record(self.library)

    def test_compilation_is_native_unprivileged_exclusive_and_diagnostic_free(self):
        query=Mock(return_value={'exit':1,'stderr':'compile failure'})
        with patch('platform.system',return_value='FreeBSD'):
            with self.assertRaisesRegex(ValueError,'compilation did not complete'):
                compile_mount_probe(self.root/'build','/native/cc',query)
        self.assertEqual(query.call_args.args[0][1:5],['-Wall','-Wextra','-Werror','-shared'])
        self.assertTrue((self.root/'build/mount-probe.c').is_file())
        with patch('platform.system',return_value='Linux'):
            with self.assertRaisesRegex(ValueError,'native login user'):
                compile_mount_probe(self.root/'forbidden','/native/cc',query)
        self.assertFalse((self.root/'forbidden').exists())

    def test_compiler_source_changes_and_foreign_source_attestation_cannot_load_a_library(self):
        def query(argv):
            Path(argv[-3]).write_bytes(b'changed compilation input')
            return {'exit':0,'stderr':''}
        with patch('platform.system',return_value='FreeBSD'):
            with self.assertRaisesRegex(ValueError,'source changed during compilation'):
                compile_mount_probe(self.root/'changed-build','/native/cc',query)
            with patch('ctypes.CDLL') as loading:
                with self.assertRaisesRegex(ValueError,'source differs from the frozen suite'):
                    NativeMountProbe({'system':'FreeBSD','source_sha256':'0'*64})
                loading.assert_not_called()
