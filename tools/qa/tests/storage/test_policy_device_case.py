"""Case binding and refusal controls; synthetic responses are not product evidence."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.linux.linux_device_policy_recipe import linux_device_policy_recipe
from lurker_lab.suites.storage.policy_device_case import PolicyDeviceFailure,PolicyDeviceFixture
from lurker_lab.suites.schema import plan_row


class PolicyDeviceCaseControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)
        self.identity=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid(),boot='original',machine='a'*64,sudo='/usr/bin/sudo')
        self.owner={'schema':1,'uid':os.getuid(),'host_id':'debian','boot':'original','machine':'a'*64,'token':'b'*32,'operation':'test'}
        self.recipe=linux_device_policy_recipe('debian');self.calls=[];self.change={};self.result_change={}
        self.case=SimpleNamespace(status='PASS',retained=[],recipe=self.recipe,planned={'key':self.recipe['key']},
                  plan_sha256='c'*64,work=self.root,guard=lambda:None,cleanup='not-needed',
                  operation=self.operation,cleanup_operation=self.operation,add_evidence=lambda *args:None)
        self.enterContext(patch('lurker_lab.suites.storage.policy_device_case.administrator_python',return_value='/usr/bin/python3.13'))
        self.fixture=PolicyDeviceFixture(self.case,self.identity,{'PATH':'/usr/bin:/bin'},self.owner)

    def observation(self,action):
        source={'device':2049,'inode':17,'mode':0o100600,'uid':os.getuid(),'gid':os.getgid(),'links':1,'bytes':536870912}
        image='/srv/build/lurker/protected/lab/policy-devices/'+self.fixture.transaction+'/image'
        loop={'schema':1,'system':'Linux','boot':'original','image':image,'source':source,'loop':'/dev/loop73','number':73,
              'device':2049,'inode':17,'bytes':536870912,'offset':0,'size_limit':0,'readonly':False,'autoclear':False,
              'direct_io':False,'block_device':os.makedev(7,73)}
        claim={'schema':1,'scope':'linux-device-refusal','lock':self.owner,'transaction':self.fixture.transaction,'image':image,
               'source':source,'header':None,'sha256':'d'*64,'loop':loop,
               'node':{'device':5,'inode':73,'mode':0o60660,'uid':0,'gid':6,'links':1,'rdevice':os.makedev(7,73)},
               'writes':{'writes':[0]*4,'discards':[0]*4,'flushes':[0]*2},'new_unit':False}
        claim.update(self.change)
        state={'schema':1,'status':'ready'}
        if action=='retire':state={'schema':1,'status':'retired','verification':dict.fromkeys(
                ('source_unchanged','node_unchanged','bytes_unchanged','writes_unchanged'),True),
                'release':{'kernel_loops':0,'process_references':0,'observed_processes':12,'descriptor_probes':34}}
        return {'schema':1,'claim':claim,'state':state}

    def operation(self,label,argv,cwd,environment,**options):
        request=json.loads(options['control_input']);self.calls.append((request,argv))
        output=self.root/('response-'+str(len(self.calls))+'.json');output.write_text(json.dumps(self.observation(request['action'])))
        return {'status':'completed','exit':0,'log':str(output)}|self.result_change

    def test_frozen_requests_have_no_caller_device_selector_and_retire_once_after_full_verification(self):
        for action in ('prepare','verify','retire'):self.fixture.call(action)
        self.assertEqual(self.fixture.state['status'],'retired');self.assertFalse(self.fixture.uncertain)
        for request,argv in self.calls:
            self.assertEqual(set(request),{'schema','lock','transaction','action'});self.assertEqual(request['lock'],self.owner)
            self.assertEqual(argv[:7],['/usr/bin/sudo','-n','/usr/bin/python3.13','-I','-S','-B','-c'])
            self.assertNotIn('import lurker_lab',argv[7]);self.assertNotIn('from lurker_lab',argv[7])
        with self.assertRaises(ValueError):self.fixture.call('retire')
        self.assertEqual(len(self.calls),3)

    def test_changed_original_digest_source_or_write_counter_retains_the_fixture_without_rebind(self):
        self.fixture.call('prepare');self.change={'sha256':'e'*64}
        with self.assertRaises(PolicyDeviceFailure):self.fixture.call('verify')
        self.assertTrue(self.fixture.uncertain);self.change={}
        with self.assertRaises(ValueError):self.fixture.call('retire',cleanup=True)
        self.assertEqual(len(self.calls),2)

    def test_foreign_backing_node_or_counter_types_cannot_admit_an_initial_device(self):
        original=self.observation('prepare')['claim']
        for changed in ({'source':original['source']|{'inode':18}}, {'loop':original['loop']|{'offset':True}},
                        {'node':original['node']|{'uid':True}}, {'writes':{'writes':[True]*4,'discards':[],'flushes':[]}},
                        {'loop':original['loop']|{'extra':'foreign-data'}}):
            self.fixture=PolicyDeviceFixture(self.case,self.identity,{},self.owner);self.change=changed
            with self.assertRaises(PolicyDeviceFailure):self.fixture.call('prepare')
            self.assertTrue(self.fixture.uncertain)

    def test_failed_or_timed_out_administrator_request_never_becomes_a_ready_fixture(self):
        self.result_change={'status':'timeout','exit':None}
        with self.assertRaises(PolicyDeviceFailure):self.fixture.call('prepare')
        self.assertIsNone(self.fixture.claim);self.assertTrue(self.fixture.uncertain)
        with self.assertRaises(ValueError):self.fixture.call('prepare')
        self.assertEqual(len(self.calls),1)

    def test_cleanup_can_preserve_an_existing_failure_but_cannot_race_a_retained_process(self):
        self.fixture.call('prepare');self.case.status='FAIL'
        self.fixture.call('verify',cleanup=True);self.fixture.call('retire',cleanup=True)
        self.assertEqual(self.case.status,'FAIL')
        ready_case=SimpleNamespace(**(vars(self.case)|{'status':'PASS'}))
        self.fixture=PolicyDeviceFixture(ready_case,self.identity,{},self.owner)
        self.fixture.case.retained.append({'kind':'process'})
        with self.assertRaises(ValueError):self.fixture.call('prepare')
        self.assertEqual(len(self.calls),3)

    def test_all_linux_device_recipes_keep_force_and_no_physical_device_credit(self):
        for host in LINUX:
            recipe=linux_device_policy_recipe(host)
            row={name:recipe[name] for name in ('key','id','host','suite','requires')}
            row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),assertions=[v['id'] for v in recipe['assertions']])
            plan_row(row);self.assertTrue(recipe['parameters']['force']);self.assertFalse(recipe['parameters']['physical_device_credit'])
            self.assertIsNone(recipe['parameters']['size_argument']);self.assertEqual(recipe['parameters']['fixture_bytes'],536870912)
            self.assertIsNone(recipe['parameters']['filesystem']);self.assertEqual(recipe['key'].split('/')[3],'none')
        with self.assertRaises(ValueError):linux_device_policy_recipe('macos')
