from datetime import timedelta
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case,CaseFailed
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.storage_fixture_case import LinuxStorageFixture
from lurker_lab.suites.storage.storage_payload_case import storage_payload_case
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


class StoragePayloadCaseControls(unittest.TestCase):
    """Synthetic protocol controls; no product package admission or qualification."""
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        recipe=storage_smoke_recipe('debian','S03')
        planned={'key':recipe['key'],'recipe_sha256':hashlib.sha256(json_bytes(recipe)).hexdigest(),
                 'assertions':[step['id'] for step in recipe['assertions']]}
        self.case=Case({'deadline':utc_text(utc_now()+timedelta(seconds=600))},planned,recipe,'1'*64,self.root/'results',self.root/'work')
        self.fixture=Mock(spec=LinuxStorageFixture);self.fixture.case=self.case;self.fixture.uncertain=False
        self.fixture.allow_reboot = False
        self.fixture.identity=SimpleNamespace(uid=os.getuid(),sudo='/usr/bin/sudo');self.fixture.transaction='a'*32
        self.fixture.owner={'uid':os.getuid()};self.fixture.environment={}
        root='/srv/build/lurker/protected/lab/storage-fixtures/'+'a'*32
        self.fixture.claim={'image':root+'/source/image','source':{'inode':73},'mountpoint':root+'/mnt'}
        self.chain={'mount':{'mountpoint':root+'/mnt','root':{'uid':os.getuid()}},'source':{'inode':73},
                    'loop':{'loop':'/dev/loop7'},'btrfs':{'bytes_used':8388608,'filesystem_uuid':'original'}}
        self.fixture.state={'status':'open','current_chain':self.chain}
        self.inputs=SimpleNamespace(tools={'python':'/assigned/python'},tools_archive=self.root/'tools.zip',tools_sha256='2'*64)
        self.phase='write';self.failure=None;self.mutate=lambda value:None;self.exit=0;self.status='completed'
        self.case.operation=Mock(side_effect=self.execute)

    def ready(self,phase='write'):
        self.phase=phase;identifier='namespace-protected-before' if phase=='namespace' else 'payload-'+phase+'-pinned-inputs'
        while self.case.recipe['assertions'][len(self.case.steps)]['id']!=identifier:
            step=self.case.recipe['assertions'][len(self.case.steps)];self.case.check(step['id'],step['expected'])

    def execute(self,label,argv,*args,**kwargs):
        phase=self.phase;manifest=json.loads(Path(argv[-1]).read_bytes());directory=Path(manifest['journal'])/phase
        directory.mkdir(parents=True)
        actions=list(NAMESPACE_ACTIONS if phase=='namespace' else payload_actions(phase))
        claim={'pid':2001,'uid':os.getuid(),'gid':os.getgid(),'phase':phase,'actions':actions,'mount':self.chain['mount'],
               'signature':'original worker native birth','signature_tz':'UTC'}
        (directory/'claim.json').write_bytes(json_bytes(claim))
        entries=[{'id':name,'status':'PASS'} for name in actions]
        if self.failure is not None:entries=entries[:self.failure+1];entries[-1]['status']='FAIL'
        receipt={'phase':phase,'uid':os.getuid(),'gid':os.getgid(),'mount':self.chain['mount'],'actions':entries,
                 'status':'PASS' if self.failure is None else 'FAIL','first_failure':None if self.failure is None else entries[-1]['id'],
                 'claim_sha256':hashlib.sha256(json_bytes(claim)).hexdigest()}
        value={'schema':1,'scope':'encrypted-mounted-payload','status':receipt['status'],'product_qualification':False,
               'pid':2001,'uid':os.getuid(),'gid':os.getgid(),'groups':os.getgroups(),'receipt':receipt,
               'native_children_terminal':True,'profile':'installed-linux-storage-v1','phase':phase,
               'source_before':copy.deepcopy(self.chain),'source_after':copy.deepcopy(self.chain)}
        self.mutate(value);log=self.case.work/'worker-output.json';log.write_bytes(json_bytes(value))
        return {'status':self.status,'argv':argv,'exit':self.exit,'retained':False,'log':str(log),'published_log':'worker-log',
                'duration_ms':1,'process':{'pid':2001,'signature':'original worker native birth','signature_tz':'UTC'}}

    def run_phase(self):return storage_payload_case(self.case,self.inputs,self.fixture,self.root/'pinned-inputs',self.phase)

    def test_every_phase_imports_each_action_and_native_source_check_in_frozen_order(self):
        self.ready();before=len(self.case.steps);self.run_phase()
        expected=['payload-write-'+name for name in payload_actions('write')]+['payload-write-source-chain-stable']
        self.assertEqual([step['id'] for step in self.case.steps[before:]],expected)
        self.ready('namespace');before=len(self.case.steps);self.run_phase()
        self.assertEqual([step['id'] for step in self.case.steps[before:]],['namespace-'+name for name in NAMESPACE_ACTIONS]+['namespace-source-chain-stable'])
        for phase in ('append','verify'):
            self.ready(phase);before=len(self.case.steps);self.run_phase()
            self.assertEqual([step['id'] for step in self.case.steps[before:]],
                             ['payload-'+phase+'-'+name for name in payload_actions(phase)]+['payload-'+phase+'-source-chain-stable'])

    def test_first_failed_payload_action_is_preserved_without_filling_later_assertions(self):
        self.ready();before=len(self.case.steps);self.failure=4;self.exit=1
        with self.assertRaises(CaseFailed):self.run_phase()
        self.assertEqual(len(self.case.steps)-before,5);self.assertEqual(self.case.steps[-1]['id'],'payload-write-write-transformer-pdf')
        self.assertEqual(self.case.steps[-1]['status'],'FAIL');self.assertEqual(self.case.status,'FAIL')
        self.assertEqual(self.case.retained,[])

    def test_post_io_source_failure_has_a_separate_predefined_failure_after_the_payload(self):
        self.ready();self.exit=1
        def change(value):value.update(status='FAIL',source_after_error_type='ValueError');value.pop('source_after')
        self.mutate=change
        with self.assertRaises(CaseFailed):self.run_phase()
        self.assertEqual(self.case.steps[-1]['id'],'payload-write-source-chain-stable')
        self.assertTrue(all(step['status']=='PASS' for step in self.case.steps[:-1]))

    def test_changed_worker_pid_or_forged_action_prefix_retains_fixture_and_fails_before_acceptance(self):
        self.ready();self.mutate=lambda value:value.update(pid=2002)
        with self.assertRaises(CaseFailed):self.run_phase()
        self.assertEqual(self.case.steps[-1]['id'],'payload-write-pinned-inputs');self.assertTrue(self.case.retained)

    def fail_before_payload(self, *, started=False, changed=False):
        self.ready()
        self.exit = 1
        self.chain['system'] = 'FreeBSD'
        def stop(value):
            value.update(status='FAIL', receipt=None, error_type='ValueError')
            value.pop('source_after')
            if changed:
                value['source_before']['source']['inode'] += 1
            if not started:
                folder = self.case.work / 'mounted-write/write'
                (folder / 'claim.json').unlink()
                folder.rmdir()
        self.mutate = stop
        with self.assertRaises(CaseFailed):
            self.run_phase()
        self.assertEqual(self.case.steps[-1]['status'], 'FAIL')

    def test_terminal_mount_error_allows_executor_to_recheck_the_grant(self):
        self.fail_before_payload()
        self.assertFalse(self.case.retained)
        self.assertTrue(any(name.endswith('mounted-write-observation.json') for name in self.case.evidence))

    def test_missing_receipt_after_start_preserves_the_workload(self):
        self.fail_before_payload(started=True)
        self.assertTrue(self.case.retained)

    def test_changed_source_before_worker_failure_preserves_the_mount(self):
        self.fail_before_payload(changed=True)
        self.assertTrue(self.case.retained)

    def test_a_forged_action_name_cannot_advance_the_case_prefix(self):
        self.ready();self.mutate=lambda value:value['receipt']['actions'][1].update(id='foreign-action')
        with self.assertRaises(CaseFailed):self.run_phase()
        self.assertEqual(self.case.steps[-1]['id'],'payload-write-pinned-inputs');self.assertTrue(self.case.retained)

    def test_timeout_cannot_import_late_green_worker_facts_or_dispatch_again(self):
        self.ready();self.status='timeout';self.exit=None
        with self.assertRaises(CaseFailed):self.run_phase()
        self.assertEqual(self.case.reason,'timeout');self.assertEqual(self.case.steps[-1]['id'],'payload-write-pinned-inputs')
        with self.assertRaises(ValueError):self.run_phase()
        self.assertEqual(self.case.operation.call_count,1)

    def test_changed_btrfs_usage_is_allowed_but_filesystem_identity_is_not(self):
        self.ready();self.mutate=lambda value:value['source_after']['btrfs'].update(bytes_used=16777216)
        self.run_phase();self.assertEqual(self.case.steps[-1]['status'],'PASS')

    def test_a_changed_filesystem_uuid_cannot_pass_the_final_source_assertion(self):
        self.ready();self.mutate=lambda value:value['source_after']['btrfs'].update(filesystem_uuid='foreign')
        with self.assertRaises(CaseFailed):self.run_phase()
        self.assertEqual(self.case.steps[-1]['id'],'payload-write-source-chain-stable')

    def test_missing_required_native_assertions_prohibits_worker_dispatch(self):
        with self.assertRaises(ValueError):self.run_phase()
        self.case.operation.assert_not_called()
