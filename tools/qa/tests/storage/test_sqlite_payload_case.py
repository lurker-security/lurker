"""R01 receipt and original-worker binding controls; native boundaries are mocked."""

import copy
import hashlib
import json
import os
from pathlib import Path
import unittest
from unittest.mock import Mock

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case, CaseFailed
from lurker_lab.suites.storage.mounted_sqlite import sqlite_mount_actions
from lurker_lab.suites.storage.sqlite_recipe import sqlite_profile_recipe
from lurker_lab.suites.storage.sqlite_profile import sqlite_profile_actions
from lurker_lab.suites.storage.storage_payload_case import storage_payload_case
from storage.test_storage_payload_case import StoragePayloadCaseControls


class SQLitePayloadCaseControls(unittest.TestCase):
    def setUp(self):
        StoragePayloadCaseControls.setUp(self)
        recipe=sqlite_profile_recipe('debian')
        planned={name:recipe[name] for name in ('host','key','id','suite','requires')}
        planned.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),assertions=[step['id'] for step in recipe['assertions']])
        self.case=Case(self.case.plan,planned,recipe,'1'*64,self.root/'results',self.root/'work')
        self.fixture.case=self.case
        self.case.operation=Mock(side_effect=self.execute)
        self.profile={'directory':{'inode':71,'uid':os.getuid(),'gid':os.getgid(),'mode':0o40700},
                      'database':{'inode':73,'uid':os.getuid(),'gid':os.getgid(),'mode':0o100600,'links':1}}

    def ready(self,phase='write'):
        self.phase=phase;target='payload-'+phase+'-'+sqlite_mount_actions(phase)[0]
        while self.case.recipe['assertions'][len(self.case.steps)]['id']!=target:
            step=self.case.recipe['assertions'][len(self.case.steps)];self.case.check(step['id'],step['expected'])

    def execute(self,label,argv,*args,**kwargs):
        manifest=json.loads(Path(argv[-1]).read_bytes());phase=self.phase
        directory=Path(manifest['journal'])/phase;directory.mkdir(parents=True)
        actions=list(sqlite_mount_actions(phase))
        claim={'pid':2001,'uid':os.getuid(),'gid':os.getgid(),'phase':phase,'actions':actions,
               'mount':self.chain['mount'],'signature':'original worker native birth','signature_tz':'UTC',
               'expected_profile':manifest['expected_profile']}
        (directory/'claim.json').write_bytes(json_bytes(claim))
        entries=[{'id':name,'status':'PASS'} for name in actions]
        if self.failure is not None:entries=entries[:self.failure+1];entries[-1]['status']='FAIL'
        receipt={'phase':phase,'uid':os.getuid(),'gid':os.getgid(),'mount':self.chain['mount'],'actions':entries,
                 'status':'PASS' if self.failure is None else 'FAIL','first_failure':None if self.failure is None else entries[-1]['id'],
                 'claim_sha256':hashlib.sha256(json_bytes(claim)).hexdigest(),'profile_identity':copy.deepcopy(self.profile),
                 'sql':{'schema':1,'scope':'sqlite-profile-workload','phase':phase,'status':'PASS','product_qualification':False,
                        'first_failure':None,'connection_closed':True,'shutdown':None,
                        'actions':[{'id':name,'status':'PASS'} for name in sqlite_profile_actions(phase)]}}
        value={'schema':1,'scope':'encrypted-mounted-payload','status':receipt['status'],'product_qualification':False,
               'pid':2001,'uid':os.getuid(),'gid':os.getgid(),'groups':os.getgroups(),'receipt':receipt,
               'native_children_terminal':True,'profile':'installed-linux-sqlite-v1','phase':phase,
               'source_before':copy.deepcopy(self.chain),'source_after':copy.deepcopy(self.chain)}
        self.mutate(value);log=self.case.work/'worker-output.json';log.write_bytes(json_bytes(value))
        return {'status':'completed','argv':argv,'exit':0 if self.failure is None else 1,'log':str(log),
                'published_log':'worker-log','duration_ms':1,
                'process':{'pid':2001,'signature':'original worker native birth','signature_tz':'UTC'}}

    def run_phase(self,expected=None):
        return storage_payload_case(self.case,self.inputs,self.fixture,None,self.phase,expected_profile=expected)

    def test_each_sql_action_is_imported_in_order_and_reopens_keep_the_original_profile(self):
        expected=None
        for phase in ('write','append','verify'):
            self.ready(phase);before=len(self.case.steps);value=self.run_phase(expected)
            expected=value['receipt']['profile_identity']
            ids=['payload-'+phase+'-'+name for name in sqlite_mount_actions(phase)]+['payload-'+phase+'-source-chain-stable']
            self.assertEqual([step['id'] for step in self.case.steps[before:]],ids)

    def test_a_changed_profile_on_reopen_cannot_receive_passing_case_credit(self):
        self.ready();self.run_phase();self.ready('append')
        self.mutate=lambda value:value['receipt']['profile_identity']['database'].update(inode=74)
        with self.assertRaises(CaseFailed):self.run_phase(self.profile)
        self.assertTrue(self.case.retained)

    def test_a_passing_receipt_with_an_open_connection_is_a_protocol_failure(self):
        self.ready();self.mutate=lambda value:value['receipt']['sql'].update(connection_closed=False)
        with self.assertRaises(CaseFailed):self.run_phase()
        self.assertTrue(self.case.retained)

    def test_a_failed_sql_assertion_remains_a_failed_case_prefix(self):
        self.ready();self.failure=5
        with self.assertRaises(CaseFailed):self.run_phase()
        self.assertEqual(self.case.steps[-1]['id'],'payload-write-'+sqlite_mount_actions('write')[5])
        self.assertEqual(self.case.retained,[])
