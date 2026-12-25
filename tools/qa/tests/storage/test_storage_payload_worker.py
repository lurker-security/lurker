import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.suites.storage.storage_payload_worker import main,storage_payload_manifest
from lurker_lab.suites.storage.mounted_payload import PayloadFailure


class StoragePayloadManifestControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        token='a'*32;base='/srv/build/lurker/protected/lab/storage-fixtures/'+token
        request={'schema':1,'lock':{'uid':os.getuid(),'token':token},'image':base+'/source/image',
                 'expected_image':{'inode':73},'loop':'/dev/loop7','mountpoint':base+'/mnt','expected_mount':{'native':'mount'}}
        self.value={'schema':1,'profile':'installed-linux-storage-v1','transaction':token,'phase':'write',
                    'uid':os.getuid(),'gid':os.getgid(),'sudo':'/usr/bin/sudo','inputs':str(self.root/'inputs'),
                    'journal':str(self.root/'new-journal'),'chain_request':request,
                    'expected_chain':{'system':'Linux','source':request['expected_image'],'image':request['image'],
                                      'mount':request['expected_mount'],'loop':{'loop':'/dev/loop7'},
                                      'btrfs':{'filesystem':'btrfs'},'profile':{'format':'luks2','cipher':'aes-xts-plain64'},
                                      'mapper':{'target':{'target':'crypt'}}}}
        self.path=self.root/'manifest.json';self.enterContext(patch('platform.system',return_value='Linux'))

    def load(self):
        self.path.write_text(json.dumps(self.value));self.path.chmod(0o600)
        return storage_payload_manifest(self.path)

    def test_installed_encrypted_profile_and_control_profile_have_separate_fixed_roots(self):
        self.assertEqual(self.load(),self.value)
        token=self.value['transaction'];self.value['profile']='native-linux-encrypted-control-v1'
        request=self.value['chain_request'];chain=self.value['expected_chain']
        request['image']=chain['image']='/srv/build/lurker/protected/lab/encrypted-controls/'+token+'/source/image'
        request['mountpoint']='/srv/build/lurker/protected/lab/encrypted-controls/'+token+'/mnt'
        self.assertEqual(self.load(),self.value)

    def test_memory_mount_foreign_uid_noncanonical_journal_and_arbitrary_device_refuse(self):
        original=json.loads(json.dumps(self.value))
        changes=[lambda v:v.update(uid=os.getuid()+1),lambda v:v.update(schema=True),
                 lambda v:v.update(profile='payload-v1'),lambda v:v.update(sudo='/untrusted/sudo'),
                 lambda v:v['expected_chain']['btrfs'].update(filesystem='tmpfs'),
                 lambda v:v['expected_chain']['mapper']['target'].update(target='linear'),
                 lambda v:v['chain_request'].update(image='/dev/sda'),
                 lambda v:v.update(journal='/srv/build/lurker/protected/lab/storage-fixtures/'+v['transaction']+'/output'),
                 lambda v:v.update(journal=str(self.root/'../outside'))]
        for change in changes:
            self.value=json.loads(json.dumps(original));change(self.value)
            with self.assertRaises(ValueError):self.load()

    def test_ext4_payload_requires_the_matching_native_chain(self):
        self.value['profile'] = 'installed-linux-ext4-v1'
        request = self.value['chain_request']
        request['lock']['host_id'] = 'debian'
        request['filesystem'] = {'type': 'ext4'}
        chain = self.value['expected_chain']
        chain.pop('btrfs')
        chain['ext4'] = {'filesystem': 'ext4', 'filesystem_id': 'private'}
        self.assertEqual(self.load(), self.value)
        self.value['profile'] = 'installed-linux-ufs1-v1'
        with self.assertRaises(ValueError):
            self.load()

    @patch('platform.system', return_value='NetBSD')
    def test_netbsd_payload_requires_the_original_cgd_and_filesystem(self, _):
        token = self.value['transaction']
        base = '/srv/build/lurker/protected/lab/netbsd-storage-fixtures/' + token
        source = {'device': 25, 'inode': 73, 'uid': os.getuid(), 'gid': os.getgid()}
        mount = {'source': '/dev/cgd0d', 'filesystem': 'ffs', 'mountpoint': base + '/mnt',
                 'fsid_authority': 'descriptor', 'readonly': False}
        native = {'backend': 'cgd', 'cipher': 'aes-xts', 'key_bits': 512, 'iv_method': 'encblkno1',
                  'verification': 'ffs', 'kdf': 'argon2id', 'kdf_version': 19, 'iterations': 3,
                  'memory_kib': 262144, 'parallelism': 2, 'salt_bits': 128, 'sha256': 'a' * 64}
        sidecar = source | {'inode': 74, 'mode': 0o100600, 'size': 300, 'profile': native}
        request = {'schema': 1, 'lock': {'uid': os.getuid(), 'boot': 'boot'}, 'image': base + '/source/image',
                   'expected_image': source, 'transaction': token, 'mountpoint': mount['mountpoint'], 'expected_mount': mount}
        cgd = {'unit': 'cgd0', 'cipher': 'aes-xts', 'path': '/dev/cgd0d',
               'backing': {'source_device': 25, 'source_inode': 73, 'authority': 'VNDIOCGET'}}
        ffs = {'filesystem': 'ufs1', 'superblock_offset': 8192, 'filesystem_id': '1234:5678'}
        chain = {'system': 'NetBSD', 'boot': 'boot', 'image': request['image'], 'source': source, 'mount': mount,
                 'profile': {'sidecar': sidecar}, 'cgd': cgd, 'ffs': ffs, 'wapbl': True}
        self.value.update(profile='installed-netbsd-ufs1-v1', sudo='/usr/pkg/bin/sudo', compiler='/usr/bin/cc',
                          chain_request=request, expected_chain=chain)
        self.assertEqual(self.load(), self.value)
        ffs['superblock_offset'] = 65536
        with self.assertRaisesRegex(ValueError, 'original NetBSD CGD/FFS'):
            self.load()
        ffs['filesystem'] = 'ufs2'
        with self.assertRaisesRegex(ValueError, 'original NetBSD CGD/FFS'):
            self.load()
        self.value['profile'] = 'installed-netbsd-storage-v1'
        self.assertEqual(self.load(), self.value)

        source['bytes'] = 512 * 1024**2
        slice_bytes = 511 * 1024**2
        self.value['profile'] = 'installed-netbsd-ntfs-v1'
        native['verification'] = 'disklabel'
        mount.update(source='/dev/cgd0a', filesystem='puffs|perfuse|fuseblk')
        chain.pop('ffs')
        chain.pop('wapbl')
        chain['ntfs'] = {'filesystem': 'ntfs', 'type': 'ntfs', 'filesystem_id': '1234567890abcdef',
                         'raw_partition': '/dev/rcgd0a', 'within_slice': True,
                         'slice_bytes': slice_bytes, 'filesystem_bytes': slice_bytes - 512}
        self.assertEqual(self.load(), self.value)
        for key, invalid in (('raw_partition', '/dev/rcgd1a'), ('filesystem_id', '0' * 16), ('within_slice', False),
                             ('slice_bytes', source['bytes']), ('filesystem_bytes', slice_bytes + 512)):
            original = chain['ntfs'][key]
            chain['ntfs'][key] = invalid
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'original NetBSD CGD/NTFS'):
                self.load()
            chain['ntfs'][key] = original
        native['verification'] = 'ffs'
        with self.assertRaisesRegex(ValueError, 'original NetBSD CGD/NTFS'):
            self.load()

        self.value['profile'] = 'installed-netbsd-fat32-v1'
        native['verification'] = 'disklabel'
        chain.pop('ntfs')
        chain['fat32'] = {'filesystem': 'fat32', 'type': 'fat32', 'filesystem_id': '1234abcd',
                          'raw_partition': '/dev/rcgd0a', 'slice_bytes': slice_bytes,
                          'filesystem_bytes': slice_bytes}
        with self.assertRaisesRegex(ValueError, 'original NetBSD CGD/FAT32'):
            self.load()
        mount['filesystem'] = 'msdos'
        self.assertEqual(self.load(), self.value)
        chain['fat32']['filesystem_id'] = '0' * 8
        with self.assertRaisesRegex(ValueError, 'original NetBSD CGD/FAT32'):
            self.load()

    def test_luks1_mounted_payload_refuses_the_other_header_format(self):
        self.value['profile'] = 'installed-linux-luks1-v1'
        with self.assertRaises(ValueError):
            self.load()
        self.value['expected_chain']['profile']['format'] = 'luks1'
        self.assertEqual(self.load(), self.value)
        self.value['profile'] = 'installed-linux-storage-v1'
        with self.assertRaises(ValueError):
            self.load()

    def test_luks1_ufs2_payload_checks_header_format_and_assigned_driver(self):
        self.value['profile'] = 'installed-linux-luks1-ufs2-v1'
        request = self.value['chain_request']
        request['lock']['host_id'] = 'fedora'
        request['filesystem'] = {'type': 'ufs2', 'driver_sha256': 'a' * 64}
        chain = self.value['expected_chain']
        del chain['btrfs']
        chain['ufs2'] = {'filesystem': 'ufs2', 'driver': {'executable': {'sha256': 'a' * 64}}}
        with self.assertRaisesRegex(ValueError, 'original Linux crypt source chain'):
            self.load()
        chain['profile']['format'] = 'luks1'
        self.assertEqual(self.load(), self.value)
        request['filesystem']['driver_sha256'] = 'b' * 64
        with self.assertRaisesRegex(ValueError, 'driver differs from the preflight digest'):
            self.load()

    def test_luks1_ufs1_payload_keeps_both_the_header_and_host_checks(self):
        self.value['profile'] = 'installed-linux-luks1-ufs1-v1'
        request = self.value['chain_request']
        request['filesystem'] = {'type': 'ufs1'}
        request['lock']['host_id'] = 'archlinux'
        chain = self.value['expected_chain']
        del chain['btrfs']
        chain['ufs1'] = {'filesystem': 'ufs1'}
        with self.assertRaisesRegex(ValueError, 'original Linux crypt source chain'):
            self.load()
        chain['profile']['format'] = 'luks1'
        self.assertEqual(self.load(), self.value)
        request['lock']['host_id'] = 'debian'
        self.assertEqual(self.load(), self.value)
        request['lock']['host_id'] = 'netbsd'
        with self.assertRaisesRegex(ValueError, 'route is not assigned to this host'):
            self.load()

    def test_luks1_native_block_profiles_check_both_format_and_filesystem(self):
        original = self.value
        for filesystem in ('ext4', 'xfs', 'ntfs', 'exfat', 'hammer2', 'zfs', 'apfs'):
            self.value = json.loads(json.dumps(original))
            self.value['profile'] = f'installed-linux-luks1-{filesystem}-v1'
            request = self.value['chain_request']
            request['lock']['host_id'] = 'debian'
            request['filesystem'] = {'type': filesystem}
            chain = self.value['expected_chain']
            chain[filesystem] = {'filesystem': filesystem}
            del chain['btrfs']
            with self.assertRaises(ValueError):
                self.load()
            chain['profile']['format'] = 'luks1'
            self.assertEqual(self.load(), self.value)
            request['filesystem'] = {'type': 'ufs2'}
            with self.assertRaises(ValueError):
                self.load()

    def test_tcrypt_payload_requires_its_fixed_native_extent(self):
        self.value['profile'] = 'installed-linux-tcrypt-v1'
        with self.assertRaises(ValueError):
            self.load()
        self.value['expected_chain']['profile'] = {'format': 'tcrypt', 'payload_bytes': 512 * 1024**2 - 256 * 1024}
        self.assertEqual(self.load(), self.value)
        self.value['expected_chain']['profile']['payload_bytes'] -= 512
        with self.assertRaises(ValueError):
            self.load()

    def test_tcrypt_native_block_profiles_bind_the_exact_filesystem(self):
        original = self.value
        for filesystem in ('ext4', 'xfs', 'exfat', 'ntfs', 'hammer2', 'zfs', 'apfs'):
            self.value = json.loads(json.dumps(original))
            self.value['profile'] = f'installed-linux-tcrypt-{filesystem}-v1'
            request = self.value['chain_request']
            request['lock']['host_id'] = 'debian'
            request['filesystem'] = {'type': filesystem}
            chain = self.value['expected_chain']
            chain[filesystem] = {'filesystem': filesystem}
            del chain['btrfs']
            with self.assertRaises(ValueError):
                self.load()
            chain['profile'] = {'format': 'tcrypt', 'payload_bytes': 512 * 1024**2 - 256 * 1024}
            self.assertEqual(self.load(), self.value)
            request['filesystem'] = {'type': 'ufs1'}
            with self.assertRaises(ValueError):
                self.load()

    def test_tcrypt_ufs2_payload_binds_the_original_driver_digest(self):
        self.value['profile'] = 'installed-linux-tcrypt-ufs2-v1'
        request = self.value['chain_request']
        request['lock']['host_id'] = 'debian'
        digest = 'a' * 64
        request['filesystem'] = {'type': 'ufs2', 'driver_sha256': digest}
        chain = self.value['expected_chain']
        del chain['btrfs']
        chain['ufs2'] = {'filesystem': 'ufs2', 'driver': {'executable': {'sha256': digest}}}
        chain['profile'] = {'format': 'tcrypt', 'payload_bytes': 512 * 1024**2 - 256 * 1024}
        self.assertEqual(self.load(), self.value)
        request['filesystem']['driver_sha256'] = 'b' * 64
        with self.assertRaisesRegex(ValueError, 'UFS2 payload driver'):
            self.load()

    def test_tcrypt_ufs1_payload_requires_an_assigned_ufs1_route_and_veracrypt_geometry(self):
        self.value['profile'] = 'installed-linux-tcrypt-ufs1-v1'
        request = self.value['chain_request']
        request['lock']['host_id'] = 'archlinux'
        request['filesystem'] = {'type': 'ufs1'}
        chain = self.value['expected_chain']
        del chain['btrfs']
        chain['ufs1'] = {'filesystem': 'ufs1'}
        with self.assertRaisesRegex(ValueError, 'original Linux crypt source chain'):
            self.load()
        chain['profile'] = {'format': 'tcrypt', 'payload_bytes': 512 * 1024**2 - 256 * 1024}
        self.assertEqual(self.load(), self.value)
        request['lock']['host_id'] = 'debian'
        self.assertEqual(self.load(), self.value)
        request['lock']['host_id'] = 'netbsd'
        with self.assertRaisesRegex(ValueError, 'route is not assigned to this host'):
            self.load()

    def test_worker_waits_original_probe_handles_before_printing_terminal_failure(self):
        first,second=Mock(),Mock();events=[]
        first.wait.side_effect=lambda:events.append('first');second.wait.side_effect=lambda:events.append('second')
        with patch('lurker_lab.suites.storage.storage_payload_worker.native_probe._probe_children',[first,second]), \
             patch('builtins.print',side_effect=lambda value:events.append(json.loads(value))):
            code=main([])
        self.assertEqual(code,1);self.assertEqual(events[:2],['first','second'])
        self.assertTrue(events[2]['native_children_terminal']);self.assertFalse(events[2]['product_qualification'])
        self.assertEqual(events[2]['error_location']['function'], 'main')
        self.assertNotIn('manifest', str(events[2]))

    def test_sqlite_profile_requires_original_file_identity_and_has_no_public_payload_input(self):
        self.value.update(profile='installed-linux-sqlite-v1',expected_profile=None)
        self.value.pop('inputs')
        self.assertEqual(self.load(),self.value)
        original=json.loads(json.dumps(self.value))
        for changes in ({'phase':'namespace'},{'expected_profile':{'foreign':1}}, {'inputs':'/outside'},
                        {'phase':'append'}, {'profile':'installed-linux-storage-v1'}):
            self.value=original|changes
            with self.assertRaises(ValueError):self.load()

    def test_manifest_fifo_link_and_writable_or_oversized_file_refuse_before_reading(self):
        os.mkfifo(self.path)
        with self.assertRaises(ValueError):storage_payload_manifest(self.path)
        self.path.unlink();self.load();original=self.root/'held';self.path.rename(original);self.path.symlink_to(original)
        with self.assertRaises(ValueError):storage_payload_manifest(self.path)
        self.path.unlink();original.rename(self.path);self.path.chmod(0o666)
        with self.assertRaises(ValueError):storage_payload_manifest(self.path)
        self.path.chmod(0o600);self.path.write_bytes(b'x'*32769)
        with self.assertRaises(ValueError):storage_payload_manifest(self.path)

    def source_refusal(self, payload):
        self.value['expected_chain']['mount']={'filesystem':'btrfs','readonly':False,
                 'root':{'uid':os.getuid(),'gid':os.getgid(),'mode':0o40700}}
        output=self.root/'native-output.json';output.write_text(json.dumps(self.value['expected_chain']))
        stderr=self.root/'native-stderr';stderr.write_bytes(b'')
        response={'exit':0,'stdout':{'path':str(output)},'stderr':{'path':str(stderr)}}
        location = dict(type='ValueError', file='<string>', function='read_luks1_profile', line=80)
        refusal = self.root/'refused.json'
        refusal.write_text(json.dumps(dict(schema=2, state='refused', error_location=location, error='private')))
        after = response | {'exit': 1, 'stdout': {'path': str(refusal)}}
        module='lurker_lab.suites.storage.storage_payload_worker.'
        with patch(module+'load_payload_inputs',return_value={}),patch(module+'administrator_python',return_value='/usr/bin/python3'), \
             patch(module+'native_probe.native_query',side_effect=[response,after]), \
             patch(module+'MountGuard'),patch(module+'run_payload_phase',side_effect=[payload]), \
             patch(module+'storage_payload_manifest',return_value=self.value),patch('builtins.print') as output:
            self.assertEqual(main([str(self.path)]), 1)
        result = json.loads(output.call_args.args[0])
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['source_after_error_type'],'ValueError')
        self.assertNotIn('private', str(result))
        return result

    def test_after_source_failure_keeps_the_observer_location_without_its_message(self):
        result = self.source_refusal({'status': 'PASS'})
        self.assertEqual(result['error_location']['function'], 'read_luks1_profile')
        self.assertEqual(result['receipt']['status'], 'PASS')

    def test_after_source_failure_cannot_replace_the_first_payload_failure_receipt(self):
        receipt={'schema':1,'status':'FAIL','first_failure':'write-bitcoin-pdf','actions':[{'id':'write-bitcoin-pdf','status':'FAIL'}]}
        result = self.source_refusal(PayloadFailure(receipt))
        self.assertEqual(result['error_type'], 'PayloadFailure')
        self.assertEqual(result['receipt'], receipt)
        self.assertNotEqual(result['error_location']['function'], 'read_luks1_profile')
