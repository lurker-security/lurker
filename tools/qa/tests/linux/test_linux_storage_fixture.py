import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from lurker_lab.suites.linux.linux_storage_fixture import (administrator_storage_fixture_source,storage_fixture_operation,
                                                    storage_fixture_directories)
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata


class StorageFixtureControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.base=Path(temporary.name)/'fixtures';self.owner={'uid':os.getuid(),'token':uuid.uuid4().hex}
        self.request={'schema':1,'lock':self.owner,'transaction':uuid.uuid4().hex,'action':'prepare'}
        module='lurker_lab.suites.linux.linux_storage_fixture.'
        self.enterContext(patch(module+'STORAGE_FIXTURE_BASE',str(self.base)))
        self.guard=self.enterContext(patch(module+'guard_owner',side_effect=lambda owner, **_:owner))
        self.enterContext(patch(module+'root_path',side_effect=lambda path,directory=False:Path(path)))
        def directory(path,mode=0o700):
            path=Path(path);path.mkdir(mode=mode,parents=True,exist_ok=True);return path
        self.enterContext(patch(module+'root_directory',side_effect=directory))
        def save(path,value):Path(path).write_text(json.dumps(value))
        self.enterContext(patch(module+'save_record',side_effect=save))
        self.directories=self.enterContext(patch(module+'storage_fixture_directories'))
        self.probe=self.enterContext(patch(module+'storage_fixture_source'))
        self.release=self.enterContext(patch(module+'encrypted_control_unreferenced',return_value={'kernel_loops':0,'process_references':0}))

    def action(self,action):return storage_fixture_operation(self.request|{'action':action})

    def test_reboot_retires_only_the_original_open_append_phase(self):
        module = 'lurker_lab.suites.linux.linux_storage_fixture.'
        boot_file = Path('/proc/sys/kernel/random/boot_id')
        current = 'original-boot'
        read_text = Path.read_text

        def read(path, *args, **kwargs):
            if path == boot_file:
                return current + '\n'
            if path == Path('/srv/build/lurker/protected/lab/active/reboot-handoff/from'):
                return 'original-boot\n'
            return read_text(path, *args, **kwargs)

        request = self.request
        with patch.object(Path, 'read_text', read), patch(module+'storage_fixture_source'):
            prepared = storage_fixture_operation(request, allow_reboot=True)
            root = self.base / request['transaction'] / 'journal'
            claim = prepared['claim']
            image = Path(claim['image'])
            image.write_bytes(b'inert')
            source = storage_source_record(image.lstat())
            old_device = source['device'] + 1
            expected_binding = {'source': source, 'source_parent_identity': claim['source_parent_identity'],
                                'mountpoint_identity': claim['mountpoint_identity']}
            for name, record in expected_binding.items():
                claim[name] = record | {'device': old_device}
            (root/'claim.json').write_text(json.dumps(claim))
            state = json.loads((root/'state.json').read_text())
            state.update(status='open', next_phase=1, current_chain={'boot': current, 'mapper': {'name': 'fixture-test'}})
            (root/'state.json').write_text(json.dumps(state))
            with self.assertRaisesRegex(ValueError, 'changed its reboot policy'):
                storage_fixture_operation(request | {'action':'inspect'})
            ready = storage_fixture_operation(request | {'action':'reboot-ready'}, allow_reboot=True)
            self.assertEqual(ready['state']['reboot_from'], current)
            self.assertTrue(ready['state']['reboot_filesystems'])
            with self.assertRaisesRegex(ValueError, 'waiting for its original reboot'):
                storage_fixture_operation(request | {'action':'observe-close-append'}, allow_reboot=True)
            with self.assertRaisesRegex(ValueError, 'differs from the original'):
                storage_fixture_operation(request | {'action':'observe-reboot'}, allow_reboot=True)
            current = 'confirmed-new-boot'
            foreign_filesystem = ready['state']['reboot_filesystems']['source'] + 1
            with patch('os.statvfs', return_value=SimpleNamespace(f_fsid=foreign_filesystem)):
                with self.assertRaisesRegex(ValueError, 'original fixture filesystems'):
                    storage_fixture_operation(request | {'action':'observe-reboot'}, allow_reboot=True)
            self.assertEqual(json.loads((root/'claim.json').read_text()), claim)
            result = storage_fixture_operation(request | {'action':'observe-reboot'}, allow_reboot=True)
            self.assertEqual(result['state']['reboot_after'], current)
            self.assertEqual((result['state']['status'],result['state']['next_phase']), ('closed',2))
            self.assertEqual({name: result['claim'][name] for name in expected_binding}, expected_binding)
            self.assertEqual(json.loads((root/'claim.json').read_text()), result['claim'])
            self.release.assert_called_once()
            with self.assertRaisesRegex(ValueError, 'original open append phase'):
                storage_fixture_operation(request | {'action':'observe-reboot'}, allow_reboot=True)

    def bind(self):
        prepared=self.action('prepare');claim=prepared['claim'];image=Path(claim['image']);image.write_bytes(b'inert')
        source={'device':1,'inode':2};profile={'uuid':'original','payload_bytes':520093696}
        self.probe.return_value=(source,profile)
        bound=self.action('bind-source')
        return bound['claim'],profile

    def test_prepare_makes_private_empty_caller_leaves_and_retire_keeps_only_journals(self):
        prepared=self.action('prepare');claim=prepared['claim']
        self.assertEqual(prepared['state']['status'],'prepared');self.assertIsNone(claim['source'])
        self.assertFalse(Path(claim['image']).exists())
        for key in ('source_parent','mountpoint'):
            self.assertEqual(Path(claim[key]).stat().st_mode&0o777,0o700)
            self.assertEqual(Path(claim[key]).stat().st_uid,os.getuid())
        retired=self.action('retire');self.assertEqual(retired['state']['status'],'retired')
        self.assertTrue((self.base/self.request['transaction']/'journal/claim.json').is_file())
        self.assertFalse(Path(claim['source_parent']).exists());self.assertFalse(Path(claim['mountpoint']).exists())
        self.release.assert_not_called()

    def test_nondefault_format_cannot_be_reopened_with_the_default_observer(self):
        for storage_format in ('luks1', 'tcrypt'):
            with self.subTest(storage_format=storage_format):
                self.request['transaction'] = uuid.uuid4().hex
                prepared = storage_fixture_operation(self.request, luks_format=storage_format)
                self.assertEqual(prepared['claim']['luks_format'], storage_format)
                with self.assertRaisesRegex(ValueError, 'original encrypted format'):
                    self.action('inspect')
                retired = storage_fixture_operation(self.request | {'action': 'retire'}, luks_format=storage_format)
                self.assertEqual(retired['state']['status'], 'retired')

    def test_existing_preparation_and_unbound_files_cannot_be_overwritten_or_removed(self):
        claim=self.action('prepare')['claim'];image=Path(claim['image']);image.write_bytes(b'preserve')
        with self.assertRaises(ValueError):self.action('prepare')
        with self.assertRaises(ValueError):self.action('retire')
        self.assertEqual(image.read_bytes(),b'preserve');self.release.assert_not_called()

    def test_failed_helper_stage_is_preserved_only_after_native_release(self):
        claim = self.action("prepare")["claim"]
        folder = Path(claim["source_parent"]) / ".lurker-vault-1aBc23"
        folder.mkdir(mode=0o700)
        stage = folder / "container"
        stage.write_bytes(b"private")
        module = "lurker_lab.suites.linux.linux_storage_fixture."
        def root_file(info):
            return storage_source_record(info) | {"gid": 0, "uid": 0}
        record = root_file(stage.stat())
        with (patch(module + "vault_stage", return_value=(str(stage), record)),
              patch(module + "storage_source_record", side_effect=root_file)):
            with self.assertRaisesRegex(ValueError, "differs from"):
                storage_fixture_operation(self.request | {"action": "preserve-stage", "failed_source": record | {"inode": 3}})
            self.assertTrue(stage.exists())
            self.release.side_effect = ValueError("active")
            with self.assertRaisesRegex(ValueError, "active"):
                self.action("preserve-stage")
            self.assertTrue(stage.exists())
            self.release.side_effect = None
            result = storage_fixture_operation(self.request | {"action": "preserve-stage", "failed_source": record})
        self.assertEqual(result["state"]["status"], "retired")
        preserved = folder.parent.parent / "journal/failed-create/container"
        self.assertEqual(preserved.read_bytes(), b"private")
        self.assertEqual(preserved.stat().st_ino, record["inode"])
        self.assertFalse(Path(claim["source_parent"]).exists())

    def test_arbitrary_unpublished_file_cannot_enter_the_journal(self):
        claim = self.action("prepare")["claim"]
        path = Path(claim["image"])
        path.write_bytes(b"private")
        with self.assertRaises(ValueError):
            self.action("preserve-stage")
        self.assertEqual(path.read_bytes(), b"private")
        self.release.assert_not_called()

    def test_binding_requires_released_original_source_and_cannot_repeat(self):
        claim,profile=self.bind()
        self.assertEqual(claim['profile'],profile);self.release.assert_called_once()
        with self.assertRaises(ValueError):self.action('bind-source')
        self.release.side_effect=ValueError('live reference')
        with self.assertRaises(ValueError):self.action('retire')
        self.assertTrue(Path(claim['image']).exists())

    def test_configured_close_protects_the_original_source_only_after_release(self):
        def action(name):
            return storage_fixture_operation(self.request | {'action': name}, configured_close=True)

        prepared = action('prepare')['claim']
        self.assertIs(prepared['configured_close'], True)
        with self.assertRaisesRegex(ValueError, 'configured close policy'):
            self.action('inspect')
        Path(prepared['image']).write_bytes(b'inert')
        source, profile = {'device': 1, 'inode': 2}, {'uuid': 'original'}
        self.probe.return_value = (source, profile)
        module = 'lurker_lab.suites.linux.linux_storage_fixture.'
        with patch(module + 'protect_configured_close_directory') as protect:
            self.release.side_effect = ValueError('live reference')
            with self.assertRaisesRegex(ValueError, 'live reference'):
                action('bind-source')
            protect.assert_not_called()
            self.release.side_effect = None
            bound = action('bind-source')['claim']
            self.assertEqual(bound, prepared | {'source': source, 'profile': profile})
            protect.assert_called_once_with(bound)
            with self.assertRaises(ValueError):
                action('bind-source')
        self.assertEqual(action('retire')['state']['status'], 'retired')

    def test_fresh_closed_source_verification_rechecks_identity_and_native_references_without_advancing_phase(self):
        claim,profile=self.bind();self.probe.reset_mock();self.release.reset_mock()
        observed=self.action('verify-closed')
        self.assertEqual(observed['state']['status'],'closed');self.assertEqual(observed['state']['next_phase'],0)
        self.probe.assert_called_once_with(claim);self.release.assert_called_once_with(claim)
        self.release.side_effect=ValueError('source still has a native reference')
        with self.assertRaises(ValueError):self.action('verify-closed')
        self.assertTrue(Path(claim['image']).exists());self.assertEqual(observed['claim']['profile'],profile)

    def test_all_three_native_observation_phases_are_ordered_and_keep_original_profile(self):
        claim,profile=self.bind();module='lurker_lab.suites.linux.linux_storage_fixture.'
        mount={'root':{'uid':os.getuid(),'gid':os.getgid(),'mode':0o40700}}
        mapper={'name':'inert-fixture-mapper-'+uuid.uuid4().hex,'path':str(self.base/'absent'),'loop':'/dev/loop7'}
        chain={'mapper':mapper,'mount':mount,'profile':profile,'btrfs':{'filesystem_uuid':'original-filesystem'}}
        with patch(module+'linux_mount_identity',return_value=mount),patch(module+'linux_btrfs_identity',return_value={'device_path':'inert'}), \
             patch(module+'linux_mapper_identity',return_value=mapper),patch(module+'observe_linux_storage',return_value=chain) as observer:
            for index,phase in enumerate(('write','append','verify')):
                with self.assertRaises(ValueError):self.action('observe-close-'+phase)
                opened=self.action('observe-open-'+phase)
                self.assertEqual(opened['state']['current_chain'],chain)
                with self.assertRaises(ValueError):self.action('retire')
                with self.assertRaises(ValueError):self.action('observe-open-'+phase)
                closed=self.action('observe-close-'+phase)
                self.assertEqual((closed['state']['status'],closed['state']['next_phase']),('closed',index+1))
            self.assertEqual(observer.call_count,3)
            with self.assertRaises(ValueError):self.action('observe-open-write')
        self.assertEqual(self.action('retire')['state']['status'],'retired')

    def test_veracrypt_zfs_fixture_resolves_the_pool_name_as_a_mapper(self):
        self.owner['host_id'] = 'ubuntu'

        def action(name):
            request = self.request | {'action': name, 'filesystem': {'type': 'zfs'}}
            return storage_fixture_operation(request, native_filesystem='zfs', luks_format='tcrypt')

        claim = action('prepare')['claim']
        Path(claim['image']).write_bytes(b'inert')
        source, profile = {'device': 1, 'inode': 2}, {'format': 'tcrypt'}
        self.probe.return_value = source, profile
        action('bind-source')
        mount = {'filesystem': 'zfs', 'source': 'lurker_image_123', 'root': {
            'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o40700}}
        mapper = {'loop': '/dev/loop7'}
        chain = {'mapper': mapper, 'mount': mount, 'profile': profile, 'zfs': {'filesystem_id': '123:456'}}
        module = 'lurker_lab.suites.linux.linux_storage_fixture.'
        with (patch(module + 'linux_mount_identity', return_value=mount),
              patch('lurker_lab.suites.linux.linux_storage_identity.linux_mapper_identity', return_value=mapper) as lookup,
              patch(module + 'observe_linux_storage', return_value=chain)):
            self.assertEqual(action('observe-open-write')['state']['current_chain'], chain)
            lookup.assert_called_once_with('/dev/mapper/lurker_image_123', luks_format='tcrypt')

    def test_foreign_owner_unknown_device_and_force_selectors_refuse(self):
        self.action('prepare');self.guard.reset_mock()
        for change in ({'schema':True},{'transaction':'../outside'},{'force':True},{'image':'/dev/sda'},{'action':'format'}):
            with self.assertRaises(ValueError):storage_fixture_operation(self.request|change)
        self.guard.assert_not_called()
        with self.assertRaises(ValueError):storage_fixture_operation(self.request|{'lock':{'uid':os.getuid(),'token':'different'},'action':'inspect'})

    def test_prepared_ufs2_fixture_cannot_rebind_its_corrected_driver(self):
        route = {'type': 'ufs2', 'driver_sha256': 'a'*64}
        self.owner['host_id'] = 'fedora'
        request = self.request | {'filesystem': route}
        prepared = storage_fixture_operation(request, allow_ufs=True)
        self.assertEqual(prepared['claim']['filesystem'], route)
        with self.assertRaisesRegex(ValueError, 'changed its frozen filesystem'):
            storage_fixture_operation(request | {'action': 'inspect',
                                                 'filesystem': route | {'driver_sha256': 'b'*64}},
                                      allow_ufs=True)
        with self.assertRaisesRegex(ValueError, 'changed its frozen filesystem'):
            self.action('inspect')
        self.assertEqual(storage_fixture_operation(request | {'action': 'retire'}, allow_ufs=True)['state']['status'],
                         'retired')

    def test_metadata_fixture_cannot_rebind_its_profile_or_observe_a_mount(self):
        request = self.request | {'metadata_profile': {'backend': 'luks1', 'cipher': 'serpent'}}
        with self.assertRaises(ValueError):
            storage_fixture_operation(request)
        prepared = storage_fixture_operation(request, allow_metadata=True)
        self.assertEqual(prepared['claim']['metadata_profile'], request['metadata_profile'])
        for change in ({'action': 'observe-open-write'}, {'action': 'inspect', 'metadata_profile': {'backend': 'luks1', 'cipher': 'aes'}}):
            with self.assertRaises(ValueError):
                storage_fixture_operation(request | change, allow_metadata=True)
        self.assertEqual(storage_fixture_operation(request | {'action': 'retire'}, allow_metadata=True)['state']['status'], 'retired')

    def test_veracrypt_metadata_fixture_admits_its_exact_closed_file_profile(self):
        profile = {'backend': 'veracrypt', 'cipher': 'serpent'}
        request = self.request | {'metadata_profile': profile}
        options = {'allow_metadata': True, 'luks_format': 'tcrypt'}
        with self.assertRaises(ValueError):
            storage_fixture_operation(request, allow_metadata=True)
        prepared = storage_fixture_operation(request, **options)
        self.assertEqual(prepared['claim']['metadata_profile'], profile)
        self.assertEqual(prepared['claim']['luks_format'], 'tcrypt')
        for change in ({'action': 'observe-open-write'},
                       {'action': 'inspect', 'metadata_profile': profile | {'cipher': 'aes'}}):
            with self.assertRaises(ValueError):
                storage_fixture_operation(request | change, **options)
        self.assertEqual(storage_fixture_operation(request | {'action': 'retire'}, **options)['state']['status'], 'retired')

    def test_luks1_ufs2_close_proves_the_original_driver_is_terminal_before_release(self):
        self.owner['host_id'] = 'fedora'
        request = self.request | {'filesystem': {'type': 'ufs2', 'driver_sha256': 'a' * 64}}

        def action(name):
            return storage_fixture_operation(request | {'action': name}, allow_ufs=True, luks_format='luks1')

        claim = action('prepare')['claim']
        Path(claim['image']).write_bytes(b'inert')
        profile = {'uuid': 'original', 'payload_bytes': 520093696}
        self.probe.return_value = ({'device': 1, 'inode': 2}, profile)
        action('bind-source')
        mount = {'root': {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o40700}}
        mapper = {'name': 'inert-fixture-mapper-' + uuid.uuid4().hex, 'path': str(self.base/'absent'),
                  'loop': '/dev/loop7'}
        process = {'pid': 27, 'start_ticks': 100}
        chain = {'mapper': mapper, 'mount': mount, 'profile': profile,
                 'ufs2': {'driver': {'process': process}, 'filesystem_id': ['00000001', '00000002']}}
        prefix = 'lurker_lab.suites.linux.linux_storage_fixture.'
        with (patch(prefix+'linux_mount_identity', return_value=mount),
              patch(prefix+'linux_profile_mapper', return_value=mapper),
              patch(prefix+'observe_linux_storage', return_value=chain) as observe,
              patch(prefix+'linux_process_stat', return_value=process | {'state': 'S'}) as driver):
            action('observe-open-write')
            self.assertEqual(observe.call_args.kwargs, {'allow_ufs': True, 'native_filesystem': None,
                                                       'luks_format': 'luks1', 'allow_confirmed_reboot': False})
            with self.assertRaisesRegex(ValueError, 'driver remains'):
                action('observe-close-write')
            self.assertEqual(action('inspect')['state']['status'], 'open')
            driver.side_effect = ProcessLookupError()
            released = action('observe-close-write')['state']
        self.assertIs(released['release']['ufs2_driver_terminal'], True)
        self.assertEqual(released['status'], 'closed')


class FrozenStorageFixtureControls(unittest.TestCase):
    def test_luks1_program_includes_one_header_reader(self):
        for allow_ufs in (False, True):
            program = administrator_storage_fixture_source(luks_format='luks1', allow_ufs=allow_ufs)
            compile(program, '<installed-luks1-fixture>', 'exec')
            self.assertEqual(program.count('def read_luks1_profile('), 1)

    def test_tcrypt_program_includes_the_fixed_geometry_reader(self):
        program = administrator_storage_fixture_source(luks_format='tcrypt')
        compile(program, '<installed-tcrypt-fixture>', 'exec')
        self.assertEqual(program.count('def read_tcrypt_geometry('), 1)

    def test_frozen_stdlib_program_has_no_formatter_mount_dispatch_or_sdk_import(self):
        source=administrator_storage_fixture_source();compile(source,'<installed-storage-fixture>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','Popen','ctypes.CDLL','mkfs.btrfs','luksFormat','shutil.rmtree'):
            self.assertNotIn(forbidden,source)
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',cwd=directory,capture_output=True)
            self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'installed storage fixture refused'))
            self.assertEqual(result.stderr,b'');self.assertEqual(list(Path(directory).iterdir()),[])

    @unittest.skipUnless(platform.system()=='Linux','native Linux descriptor mount IDs are required')
    def test_original_directory_replacement_symlink_and_nonempty_leaf_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();claim={}
            for name in ('source_parent','mountpoint'):
                path=root/name;path.mkdir(mode=0o700)
                claim[name]=str(path);claim[name+'_identity']=mount_root_metadata(path.stat())
            storage_fixture_directories(claim)
            unexpected=root/'mountpoint/unexpected';unexpected.write_bytes(b'preserve')
            with self.assertRaises(ValueError):storage_fixture_directories(claim)
            storage_fixture_directories(claim,mounted=True);unexpected.unlink()
            original=root/'original';(root/'source_parent').rename(original)
            (root/'source_parent').mkdir(mode=0o700)
            with self.assertRaises(ValueError):storage_fixture_directories(claim)
            (root/'source_parent').rmdir();(root/'source_parent').symlink_to(original,target_is_directory=True)
            with self.assertRaises(OSError):storage_fixture_directories(claim)
