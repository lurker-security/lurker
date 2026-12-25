import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_storage_identity import (administrator_storage_source,luks2_header_identity,
                                                      linux_storage_route,observe_linux_storage)


class LuksHeaderIdentityControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.path=Path(temporary.name)/'header';self.packet=bytearray(512)
        self.packet[:6]=b'LUKS\xba\xbe';struct.pack_into('>H',self.packet,6,2);struct.pack_into('>Q',self.packet,8,16384)
        self.packet[72:78]=b'sha256';self.packet[168:204]=b'12345678-9abc-def0-1234-56789abcdef0'

    def observe(self):
        self.path.write_bytes(self.packet)
        descriptor=os.open(self.path,os.O_RDONLY)
        try:return luks2_header_identity(descriptor)
        finally:os.close(descriptor)

    def test_primary_header_projects_only_format_uuid_and_header_size(self):
        self.assertEqual(self.observe(),{'format':'luks2','uuid':'12345678-9abc-def0-1234-56789abcdef0','primary_header_bytes':16384})

    def test_foreign_version_geometry_uuid_and_secondary_header_refuse(self):
        original=bytes(self.packet)
        for offset,bytes_ in ((0,b'OTHER!'),(6,b'\0\1'),(8,struct.pack('>Q',8192)),(8,struct.pack('>Q',32769)),
                               (72,b'unknown'),(168,b'0'*36),(204,b'bad!'),(256,struct.pack('>Q',16384))):
            self.packet=bytearray(original);self.packet[offset:offset+len(bytes_)]=bytes_
            with self.assertRaises(ValueError):self.observe()


class NativeStorageChainControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.image=self.root/'image';self.image.write_bytes(b'fixture')
        self.mounted={'filesystem':'btrfs','readonly':False,'mount_root':'/','mountpoint':str(self.root)}
        self.source={'fixture':'owned-source'};self.header={'uuid':'12345678-9abc-def0-1234-56789abcdef0'}
        self.mapper={'name':'owned','uuid':'CRYPT-LUKS2-123456789abcdef0123456789abcdef0-owned',
                     'loop':'/dev/loop7','readonly':False,'bytes':520093696}
        self.btrfs={'device_path':'/dev/mapper/owned','device_bytes':520093696,'bytes_used':8388608,'filesystem_uuid':'btrfs-uuid'}
        self.loop={'bytes':536870912,'readonly':False}
        self.profile={'uuid':self.header['uuid'],'payload_bytes':self.mapper['bytes']}
        self.request={'schema':1,'lock':{'uid':os.getuid(),'boot':'original-boot'},'image':str(self.image),
                      'expected_image':self.source,'loop':'/dev/loop7','mountpoint':str(self.root),'expected_mount':self.mounted}
        prefix='lurker_lab.suites.linux.linux_storage_identity.'
        self.enterContext(patch('os.geteuid',return_value=0));self.enterContext(patch('platform.system',return_value='Linux'))
        self.guard=self.enterContext(patch(prefix+'guard_owner',return_value=self.request['lock']))
        self.mount=self.enterContext(patch(prefix+'linux_mount_identity',return_value=self.mounted))
        self.fs=self.enterContext(patch(prefix+'linux_btrfs_identity',return_value=self.btrfs))
        self.dm=self.enterContext(patch(prefix+'linux_mapper_identity',return_value=self.mapper))
        self.lo=self.enterContext(patch(prefix+'observe_linux_loop',return_value=self.loop))
        self.record=self.enterContext(patch(prefix+'storage_source_record',return_value=self.source))
        self.hdr=self.enterContext(patch(prefix+'luks2_header_identity',return_value=self.header))
        self.profile_probe=self.enterContext(patch(prefix+'read_luks2_profile',return_value=self.profile))

    def test_exact_chain_joins_native_btrfs_device_mapper_uuid_and_original_image_loop(self):
        result=observe_linux_storage(self.request)
        self.assertEqual((result['header'],result['mapper'],result['loop'],result['btrfs']),
                         (self.header,self.mapper,self.loop,self.btrfs))
        self.assertEqual(self.guard.call_count,2);self.assertEqual(self.mount.call_count,2)
        self.assertEqual(self.lo.call_args.kwargs,{'live_payload':True,'allow_confirmed_reboot':False})
        self.assertEqual(result['profile'],self.profile);self.assertEqual(self.profile_probe.call_count,2)

    def test_reboot_observation_records_the_confirmed_loop_boot(self):
        self.lo.return_value = self.loop | {'boot': 'confirmed-new-boot'}
        result = observe_linux_storage(self.request, allow_confirmed_reboot=True)
        self.assertEqual(result['boot'], 'confirmed-new-boot')
        self.assertEqual(self.lo.call_args.kwargs, {'live_payload': True, 'allow_confirmed_reboot': True})

    def test_foreign_mount_mapper_loop_extent_and_luks_uuid_refuse(self):
        for mock,original,changes in ((self.mount,self.mounted,{'readonly':True}),
                                      (self.dm,self.mapper,{'readonly':True}),
                                      (self.dm,self.mapper,{'loop':'/dev/loop8'}),
                                      (self.dm,self.mapper,{'uuid':'CRYPT-LUKS2-foreign-owned'}),
                                      (self.fs,self.btrfs,{'device_bytes':100}),
                                      (self.profile_probe,self.profile,{'payload_bytes':100}),
                                      (self.profile_probe,self.profile,{'uuid':'foreign-uuid'}),
                                      (self.lo,self.loop,{'readonly':True})):
            mock.return_value=original|changes
            with self.assertRaises(ValueError):observe_linux_storage(self.request)
            mock.return_value=original

    def test_changed_native_chain_during_observation_refuses_but_allocated_usage_can_change(self):
        self.fs.side_effect=[self.btrfs,self.btrfs|{'bytes_used':self.btrfs['bytes_used']+4096}]
        self.assertEqual(observe_linux_storage(self.request)['btrfs'],self.btrfs)
        self.fs.side_effect=[self.btrfs,self.btrfs|{'filesystem_uuid':'different'}]
        with self.assertRaises(ValueError):observe_linux_storage(self.request)

    def test_changed_profile_and_checksum_failure_refuse_the_mounted_chain(self):
        self.profile_probe.side_effect=[self.profile,self.profile|{'argon2_iterations':999}]
        with self.assertRaises(ValueError):observe_linux_storage(self.request)
        self.profile_probe.side_effect=ValueError('invalid metadata checksum')
        with self.assertRaises(ValueError):observe_linux_storage(self.request)

    def test_luks1_requires_explicit_admission_and_matching_mapper_format(self):
        prefix = 'lurker_lab.suites.linux.linux_storage_identity.'
        luks1_uuid = self.mapper['uuid'].replace('LUKS2', 'LUKS1')
        profile = self.profile | {'format': 'luks1'}
        self.dm.return_value = self.mapper | {'uuid': luks1_uuid}
        with patch(prefix+'read_luks1_profile', return_value=profile) as read_luks1:
            value = observe_linux_storage(self.request, luks_format='luks1')
            self.assertEqual(value['header'], self.header | {'format': 'luks1'})
            self.assertEqual(value['profile'], profile)
            self.assertEqual(read_luks1.call_count, 2)
            self.dm.assert_called_with('/dev/mapper/owned', luks_format='luks1')
            with self.assertRaisesRegex(ValueError, 'image UUID and format'):
                observe_linux_storage(self.request)
            self.dm.return_value = self.mapper
            with self.assertRaisesRegex(ValueError, 'image UUID and format'):
                observe_linux_storage(self.request, luks_format='luks1')
            self.dm.return_value = self.mapper | {'uuid': luks1_uuid}
            read_luks1.side_effect = [profile, profile | {'payload_offset': 4096}]
            with self.assertRaisesRegex(ValueError, 'changed during admission'):
                observe_linux_storage(self.request, luks_format='luks1')

    def test_tcrypt_joins_its_own_fixed_payload_extent_without_a_luks_header(self):
        size = 512 * 1024**2
        payload = size - 256 * 1024
        with self.image.open('r+b') as file:
            file.truncate(size)
        self.dm.return_value = self.mapper | {'uuid': 'CRYPT-TCRYPT-owned', 'bytes': payload}
        self.fs.return_value = self.btrfs | {'device_bytes': payload}
        observed = observe_linux_storage(self.request, luks_format='tcrypt')
        self.assertEqual(observed['profile'], {'format': 'tcrypt', 'payload_bytes': payload})
        self.hdr.assert_not_called()
        self.profile_probe.assert_not_called()
        self.dm.assert_called_with('/dev/mapper/owned', luks_format='tcrypt')
        self.dm.return_value['bytes'] -= 512
        self.fs.return_value['device_bytes'] -= 512
        with self.assertRaisesRegex(ValueError, 'independently checked encrypted payload'):
            observe_linux_storage(self.request, luks_format='tcrypt')

    def test_luks1_block_filesystem_chain_rechecks_the_matched_mapper(self):
        prefix = 'lurker_lab.suites.linux.linux_storage_identity.'
        mapper = self.mapper | {'uuid': self.mapper['uuid'].replace('LUKS2', 'LUKS1')}
        profile = self.profile | {'format': 'luks1'}
        lock = self.request['lock'] | {'host_id': 'debian'}
        self.guard.return_value = lock
        for filesystem in ('ext4', 'xfs'):
            with self.subTest(filesystem=filesystem):
                mount = self.mounted | {'filesystem': filesystem}
                self.mount.return_value = mount
                request = self.request | {'lock': lock, 'filesystem': {'type': filesystem}, 'expected_mount': mount}
                filesystem_identity = {'filesystem_id': 'original-fixture'}
                with (patch(prefix+'linux_profile_mapper', return_value=mapper) as locate,
                      patch(prefix+'read_luks1_profile', return_value=profile),
                      patch(prefix+f'linux_{filesystem}_identity', return_value=filesystem_identity) as inspect):
                    value = observe_linux_storage(request, native_filesystem=filesystem, luks_format='luks1')
                    self.assertEqual(value[filesystem], filesystem_identity)
                    self.assertEqual(locate.call_count, 2)
                    locate.assert_called_with(profile, luks_format='luks1')
                    inspect.assert_called_with(mount, mapper)

    def test_wrong_schema_or_original_lock_refuses_before_mount_open(self):
        prefix='lurker_lab.suites.linux.linux_storage_identity.'
        with patch(prefix+'open_mount_directory') as opening:
            for request in (self.request|{'schema':True},self.request|{'command':'forbidden'}):
                with self.assertRaises(ValueError):observe_linux_storage(request)
            self.guard.side_effect=ValueError('foreign original owner')
            with self.assertRaises(ValueError):observe_linux_storage(self.request)
            opening.assert_not_called()


class FrozenNativeStorageSourceControls(unittest.TestCase):
    def test_stdlib_only_observer_compiles_and_rejects_malformed_requests_without_side_effects(self):
        source=administrator_storage_source();compile(source,'<native-storage>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','O_RDWR','O_WRONLY','dmsetup'):
            self.assertNotIn(forbidden,source)
        with tempfile.TemporaryDirectory() as directory:
            for packet in (b'{}',b'{"schema":1,"schema":1}',b'x'*32769):
                result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=packet,cwd=directory,capture_output=True)
                value=json.loads(result.stdout)
                self.assertEqual((result.returncode,value['state'],value['error']),(1,'refused','native storage observation refused'))
                self.assertEqual(value['schema'], 2)
                location = value['error_location']
                self.assertEqual(set(location), {'type', 'file', 'line', 'function'})
                self.assertEqual(location['type'], value['error_type'])
                self.assertGreater(location['line'], 0)
                if packet == b'{}':
                    self.assertEqual(location['function'], 'observe_linux_storage')
                self.assertEqual(result.stderr,b'');self.assertEqual(list(Path(directory).iterdir()),[])

    def test_ufs_program_compiles_and_keeps_default_program_restricted(self):
        source = administrator_storage_source(allow_ufs=True)
        self.assertLess(len(source.encode()), 128*1024)
        compile(source, '<native-ufs-storage>', 'exec')
        self.assertIn('def observe_linux_ufs2(', source)
        self.assertNotIn('def observe_linux_ufs2(', administrator_storage_source())

    def test_luks1_program_includes_its_reader_and_the_selected_ufs2_observer(self):
        source = administrator_storage_source(luks_format='luks1')
        compile(source, '<native-luks1-storage>', 'exec')
        self.assertIn('def read_luks1_profile(', source)
        self.assertNotIn('def read_luks1_profile(', administrator_storage_source())
        for filesystem in ('ext4', 'xfs'):
            program = administrator_storage_source(luks_format='luks1', native_filesystem=filesystem)
            compile(program, '<native-luks1-block-storage>', 'exec')
            self.assertIn(f'def linux_{filesystem}_identity(', program)
        ufs2 = administrator_storage_source(luks_format='luks1', allow_ufs=True)
        compile(ufs2, '<native-luks1-ufs2-storage>', 'exec')
        self.assertIn('def read_luks1_profile(', ufs2)
        self.assertIn('def observe_linux_ufs2(', ufs2)
        with self.assertRaises(ValueError):
            administrator_storage_source(luks_format='tcrypt', allow_ufs=True)

    def test_tcrypt_ufs_program_requires_its_explicit_filesystem(self):
        for filesystem, observer in [('ufs1', 'linux_ufs1_identity'), ('ufs2', 'observe_linux_ufs2')]:
            with self.subTest(filesystem=filesystem):
                source = administrator_storage_source(luks_format='tcrypt', native_filesystem=filesystem, allow_ufs=True)
                compile(source, f'<native-tcrypt-{filesystem}-storage>', 'exec')
                self.assertIn('def read_tcrypt_geometry(', source)
                self.assertIn(f'def {observer}(', source)
                with self.assertRaises(ValueError):
                    administrator_storage_source(luks_format='tcrypt', native_filesystem=filesystem)


class LinuxStorageRouteTests(unittest.TestCase):
    def test_frozen_ufs2_route_cannot_use_ufs1(self):
        owner = {'host_id': 'ubuntu'}
        ufs2 = {'type': 'ufs2', 'driver_sha256': 'f' * 64}
        self.assertEqual(linux_storage_route({'filesystem': ufs2}, owner, allow_ufs=True, native_filesystem='ufs2'), ufs2)
        with self.assertRaises(ValueError):
            linux_storage_route({'filesystem': {'type': 'ufs1'}}, owner, allow_ufs=True, native_filesystem='ufs2')
        self.assertEqual(linux_storage_route({'filesystem': {'type': 'ufs1'}}, owner,
                                            allow_ufs=True, native_filesystem='ufs1'), {'type': 'ufs1'})
        with self.assertRaises(ValueError):
            linux_storage_route({'filesystem': ufs2}, owner, allow_ufs=True, native_filesystem='ufs1')

    def test_an_explicit_block_filesystem_cannot_use_the_btrfs_route(self):
        for filesystem in ('ext4', 'xfs'):
            with self.assertRaisesRegex(ValueError, 'filesystem route is missing'):
                linux_storage_route({}, {'host_id': 'debian'}, native_filesystem=filesystem)

    def test_only_assigned_hosts_may_select_a_ufs_route(self):
        ufs1 = {'type': 'ufs1'}
        ufs2 = {'type': 'ufs2', 'driver_sha256': 'f'*64}
        self.assertEqual(linux_storage_route({}, {}), {'type': 'btrfs'})
        linux_hosts = ('archlinux', 'debian', 'fedora', 'gentoo', 'opensuse', 'ubuntu')
        for route, host in [(ufs1, host) for host in linux_hosts] + [(ufs2, 'fedora')]:
            request = {'filesystem': route}
            self.assertEqual(linux_storage_route(request, {'host_id': host}, allow_ufs=True), route)
            with self.assertRaises(ValueError):
                linux_storage_route(request, {'host_id': host})
            with self.assertRaises(ValueError):
                linux_storage_route(request, {'host_id': 'freebsd'}, allow_ufs=True)
        for route in ({'type': 'ufs2'}, {'type': 'ufs2', 'driver_sha256': 'garbage'}):
            with self.assertRaises(ValueError):
                linux_storage_route({'filesystem': route}, {'host_id': 'fedora'}, allow_ufs=True)
