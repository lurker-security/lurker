import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.linux import linux_reboot_case as reboot
from lurker_lab.suites.storage.storage_fixture_case import LinuxStorageFixture,StorageFixtureFailure
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe
from lurker_lab.suites.linux.linux_reboot_recipe import linux_reboot_recipe
from lurker_lab.suites.storage.sqlite_recipe import sqlite_profile_recipe


class StorageFixtureCaseControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.identity=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid(),machine='a'*64,boot='original',sudo='/usr/bin/sudo')
        recipe=storage_smoke_recipe('debian','S03')
        self.case=SimpleNamespace(recipe=recipe,planned={'key':recipe['key']},plan_sha256='1'*64,status='PASS',retained=[],
                                  work=self.root,guard=Mock(),add_evidence=Mock())
        self.enterContext(patch('platform.system',return_value='Linux'))
        self.enterContext(patch('lurker_lab.suites.storage.storage_fixture_case.administrator_python',return_value='/usr/bin/python3.13'))
        self.owner={'schema':1,'token':'b'*32,'operation':'fixture-control','machine':self.identity.machine,
                    'boot':self.identity.boot,'uid':os.getuid(),'host_id':'debian'}
        self.fixture=LinuxStorageFixture(self.case,SimpleNamespace(),self.identity,{},self.owner)
        root='/srv/build/lurker/protected/lab/storage-fixtures/'+self.fixture.transaction
        self.claim={'scope':'installed-storage-fixture','lock':self.owner,'transaction':self.fixture.transaction,
                    'image':root+'/source/image','source_parent':root+'/source','mountpoint':root+'/mnt','source':None,'profile':None}
        self.state={'status':'prepared','next_phase':0,'current_chain':None}
        self.exit=0;self.process_status='completed';self.sequence=0
        def execute(*args,**kwargs):
            self.sequence+=1;path=self.root/('result-'+str(self.sequence));path.write_bytes(json_bytes({'schema':1,'claim':self.claim,'state':self.state}))
            return {'status':self.process_status,'exit':self.exit,'log':str(path)}
        self.case.operation=Mock(side_effect=execute);self.case.cleanup_operation=Mock(side_effect=execute)

    def test_sqlite_case_has_a_separate_transaction_and_cannot_mutate_its_backend(self):
        recipe=sqlite_profile_recipe('debian');self.case.recipe=recipe;self.case.planned={'key':recipe['key']}
        fixture=LinuxStorageFixture(self.case,SimpleNamespace(),self.identity,{},self.owner)
        self.assertNotEqual(fixture.transaction,self.fixture.transaction)
        recipe['parameters']['profile']['backend']='foreign'
        with self.assertRaises(ValueError):LinuxStorageFixture(self.case,SimpleNamespace(),self.identity,{},self.owner)

    def test_request_uses_only_frozen_os_python_and_original_lock_in_nonsecret_control_pipe(self):
        self.fixture.call('prepare');call=self.case.operation.call_args
        self.assertEqual(call.args[1][:7],['/usr/bin/sudo','-n','/usr/bin/python3.13','-I','-S','-B','-c'])
        self.assertNotIn('import lurker_lab',call.args[1][7])
        request=json.loads(call.kwargs['control_input'])
        self.assertEqual(request,{'schema':1,'lock':self.owner,'transaction':self.fixture.transaction,'action':'prepare'})
        self.assertEqual(self.fixture.transaction,hashlib.sha256(('1'*64+'/'+self.case.planned['key']).encode()).hexdigest()[:32])
        with self.assertRaises(ValueError):self.fixture.call('prepare')

    def test_refused_original_operation_cannot_be_replayed_or_made_certain_by_a_journal_inspect(self):
        self.exit=1
        with self.assertRaises(StorageFixtureFailure):self.fixture.call('prepare')
        self.assertTrue(self.fixture.uncertain)
        with self.assertRaises(ValueError):self.fixture.call('prepare')
        self.assertEqual(self.case.operation.call_count,1)
        self.exit=0;self.fixture.call('inspect')
        self.assertTrue(self.fixture.uncertain)
        with self.assertRaises(ValueError):self.fixture.call('retire')

    def test_changed_claim_or_source_binding_is_rejected_and_retained(self):
        self.fixture.call('prepare');self.claim['source']={'inode':73};self.claim['profile']={'uuid':'original'}
        self.state['status']='closed';self.fixture.call('bind-source')
        # Stored facts must not alias the mocked OS observation objects.
        self.claim['source']={'inode':74}
        with self.assertRaises(StorageFixtureFailure):self.fixture.call('inspect')
        self.assertTrue(self.fixture.uncertain)
        self.claim['source']={'inode':73};self.fixture.call('inspect')
        self.assertTrue(self.fixture.uncertain)
        with self.assertRaises(ValueError):self.fixture.call('retire')

    def test_confirmed_linux_reboot_accepts_only_device_numbers_on_the_original_filesystems(self):
        recipe = linux_reboot_recipe('debian', backend='luks1')
        self.case.recipe = recipe
        self.case.planned = {'key': recipe['key']}
        self.identity.boot = 'next'
        fixture = LinuxStorageFixture(self.case, SimpleNamespace(), self.identity, {}, self.owner, after_reboot=True)
        root = fixture.base + '/' + fixture.transaction
        self.claim.update(transaction=fixture.transaction, image=root+'/source/image', source_parent=root+'/source',
                          mountpoint=root+'/mnt', reboot=True, luks_format='luks1', profile={'uuid': 'original'})
        binding = {'source': {'inode': 42, 'device': 10}, 'source_parent_identity': {'inode': 43, 'device': 10},
                   'mountpoint_identity': {'inode': 44, 'device': 10}}
        self.claim.update(binding)
        filesystems = {'source': 123, 'source_parent': 123, 'mount_underlay': 123}
        self.state.update(status='open', next_phase=1, reboot_from='original', reboot_filesystems=filesystems)
        fixture.sequence = 1
        fixture.call('inspect')
        self.state.update(status='closed', next_phase=2, reboot_after='next')
        self.claim.update({key: record | {'device': 11} for key, record in binding.items()})
        result = fixture.call('observe-reboot')
        self.assertEqual(result['claim']['source'], {'inode': 42, 'device': 11})
        self.claim['source'] = {'inode': 43, 'device': 11}
        with self.assertRaises(StorageFixtureFailure):
            fixture.call('verify-closed')

    def test_final_reboot_check_uses_the_verified_source_on_the_current_boot(self):
        original = {'device': 51, 'inode': 200101}
        rebound = original | {'device': 54}
        password = b'fixture credential'
        context = {'identity': self.identity, 'inputs': Mock(), 'state': {}, 'lock': self.owner,
                   'reboot_checkpoint': {'source': original, 'sequence': 6,
                                         'credential_sha256': hashlib.sha256(password).hexdigest()}}
        for source, expected in ((rebound, True), (rebound | {'inode': 200102}, False)):
            with self.subTest(source=source):
                case = Mock(work=self.root, recipe={'id': 'V10'}, retained=[])
                observations = [
                    {'claim': {'source': original}},
                    {'claim': {'source': rebound}, 'state': {'reboot_after': self.identity.boot}},
                    {'claim': {'source': source}, 'state': {'next_phase': 3}},
                ]
                with patch.multiple(
                        reboot, begin_storage_reboot_case=Mock(return_value=True), private_environment=Mock(),
                        CliStorageFrontend=Mock(), capture_storage=Mock(return_value=(None, {'valid': True})),
                        regular_bytes=Mock(return_value=password), observe=Mock(side_effect=observations),
                        storage_resources_released=Mock(return_value=True), mounted_phase=Mock(),
                        installed_package_unchanged=Mock(return_value={'bytes_match': True, 'admin_owned': True}),
                        cleanup_storage_smoke=Mock(return_value={'clean': True, 'inventory_restored': True})):
                    reboot.run_file_reboot_case(case, context, Mock())
                case.check.assert_any_call('source-identity-stable', expected)

    def test_cleanup_is_restricted_to_observation_and_retirement_without_any_create(self):
        self.fixture.call('prepare');self.case.status='FAIL'
        for action in ('prepare','bind-source','observe-open-write'):
            with self.assertRaises(ValueError):self.fixture.call(action,cleanup=True)
        self.state['status']='retired';self.fixture.call('retire',cleanup=True)
        self.assertEqual(self.case.cleanup_operation.call_count,1)
        self.assertEqual(self.case.status,'FAIL')

    def test_fresh_closed_observation_cannot_accept_an_open_state(self):
        self.fixture.call('prepare');self.state['status']='open'
        with self.assertRaises(StorageFixtureFailure):self.fixture.call('verify-closed')
        self.assertTrue(self.fixture.uncertain)

    def test_foreign_paths_malformed_observations_and_retained_process_refuse(self):
        self.claim['image']='/dev/sda'
        with self.assertRaises(StorageFixtureFailure):self.fixture.call('prepare')
        self.case.retained.append({'pid':2001})
        with self.assertRaises(ValueError):self.fixture.call('inspect')
        self.assertEqual(self.case.operation.call_count,1)

    def test_mounted_payload_guard_requires_the_original_bound_source_and_open_state(self):
        self.fixture.call('prepare')
        with self.assertRaises(ValueError):self.fixture.mount_guard()
        self.claim['source']={'inode':73};self.claim['profile']={'uuid':'original'};self.state['status']='closed'
        self.fixture.call('bind-source')
        self.state.update(status='open',current_chain={'source':self.claim['source'],'profile':self.claim['profile'],'mount':{'native':'identity'}})
        self.fixture.call('observe-open-write')
        with patch('lurker_lab.suites.storage.storage_fixture_case.MountGuard') as guard:
            self.fixture.mount_guard();guard.assert_called_once_with(self.claim['mountpoint'],{'native':'identity'},os.getuid())
