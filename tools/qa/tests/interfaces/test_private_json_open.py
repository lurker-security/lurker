"""Connect real private pipes to scripted open-observer admission controls."""

from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json,read_json
from lurker_lab.suites.interfaces.helper_open_client import validate_helper_open_request
from lurker_lab.suites.linux.linux_storage_fixture import STORAGE_FIXTURE_BASE
from lurker_lab.suites.interfaces.private_json import execute_private_json
from lurker_lab.suites.interfaces.private_json_facts import admit_private_json_result
from lurker_lab.suites.interfaces.private_json_worker import helper_input,serve
from lurker_lab.suites.storage.storage_commands import storage_helper_request
from interfaces.test_helper_open_facts import open_observer_facts
from interfaces import test_private_json_admission as fixtures


class PrivateJsonOpenControls(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.PrivateJsonAdmissionControls();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.root=self.fixture.root;self.context=self.fixture.context;self.mode='complete';self.clients=[]
        _,self.open,_,_=open_observer_facts(self.context)
        self.request=storage_helper_request('debian','open-write',self.open['image'],self.open['image'].rsplit('/source/image',1)[0]+'/mnt',self.fixture.credentials[0])
        self.data,self.credentials=helper_input(self.request)
        intent=read_json(self.root/'intent.json');intent['helper_open']=self.open;atomic_json(self.root/'intent.json',intent)
        parent=self
        class Client:
            def __init__(self,context,open,root,deadline,guardian,launcher):
                self.context,self.open=context,open;self.failure=None;self.finished=False;self.waits=0
                _,_,self.ready,self.completed=open_observer_facts(context,guardian,launcher)
                self.ready['deadline']=deadline
                self.identity={'pid':guardian['pid']+99,'signature':parent.fixture.guardian['signature'],'signature_tz':'UTC'}
                parent.clients.append(self)
            def start(self):
                parent.assertEqual(parent.fixture.written,b'')
                if parent.mode=='ready-refuse':
                    self.failure='observer-ready-invalid';self.ready=None;raise ValueError('scripted readiness refusal')
                if parent.mode=='retain':
                    process=parent.fixture.start_inspector();parent.fixture.inspectors.append(process)
                    self.identity={'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'}
                return self.ready
            def poll(self):pass
            def finish(self,*,caller_reaped,output_eof):
                parent.assertIs(caller_reaped,True);parent.assertIs(output_eof,True)
                parent.assertTrue(all(process.poll() is not None for process in parent.fixture.children))
                if parent.mode in {'retire-refuse','retain'}:
                    self.failure='observer-retirement-invalid';return False
                self.finished=True;return True
            def active(self):
                return [self.identity] if parent.mode=='retain' and any(p.poll() is None for p in parent.fixture.inspectors) else []
            def observation(self):
                valid=self.finished and self.failure is None
                return {'schema':1,'valid':valid,'ready':self.ready,'retirement':self.completed['observation'] if valid else None,
                        'process':self.identity,'error':self.failure,'resources_unproven':not valid}
            def wait(self):
                self.waits+=1
                for process in parent.fixture.inspectors:process.wait()
        self.enterContext(patch('lurker_lab.suites.interfaces.private_json_worker.HelperOpenObserverClient',Client))

    def run_case(self):
        serve(self.root,self.data,self.credentials);value=read_json(self.root/'result.json');child=read_json(self.root/'child.json')
        self.assertTrue(admit_private_json_result(value,self.root,self.fixture.guardian,self.fixture.deadline,child,
                                                  helper_admission=self.context,helper_open=self.open))
        self.fixture.assert_private_and_terminal();return value

    def test_observer_readiness_precedes_request_bytes_and_original_completion_precedes_finish(self):
        value=self.run_case();self.assertTrue(value['protocol_valid']);self.assertFalse(value['retained'])
        self.assertEqual(bytes(self.fixture.written),self.data);self.assertTrue(value['helper_open_lifetime']['valid'])
        self.assertFalse(value['helper_open_lifetime']['retirement']['mounted_source_proven'])
        self.assertEqual(value['helper_open_processes'],[]);self.assertEqual(len(self.clients),1)

    def test_readiness_refusal_never_writes_a_request_even_during_final_draining(self):
        self.mode='ready-refuse';value=self.run_case()
        self.assertEqual((self.fixture.written,value['input_complete']), (b'',False))
        self.assertEqual(value['protocol_error'],'helper-open-input-refused');self.assertTrue(value['retained'])
        self.assertFalse(value['helper_open_lifetime']['valid']);self.assertIsNotNone(value['helper_input'])

    def test_retirement_refusal_preserves_the_original_result_after_draining(self):
        self.mode='retire-refuse';value=self.run_case()
        self.assertEqual(value['protocol_error'],'helper-open-unproven');self.assertTrue(value['retained'])
        self.assertEqual(bytes(self.fixture.written),self.data);self.assertIsNone(value['helper_open_lifetime']['retirement'])
        self.assertEqual(read_json(self.root/'result.json'),value);self.assertTrue((self.root/'eventual.json').is_file())

    def test_live_original_observer_is_retained_until_its_natural_completion(self):
        self.mode='retain';value=self.run_case();self.assertTrue(value['retained'])
        self.assertEqual(len(value['helper_open_processes']),1)
        self.assertEqual(value['helper_open_processes'][0]['pid'],self.fixture.inspectors[0].pid)
        self.assertEqual(read_json(self.root/'result.json'),value);self.assertTrue(self.clients[0].waits)

    def test_unknown_lifecycle_fields_or_false_success_cannot_enter_a_private_receipt(self):
        value=self.run_case();child=read_json(self.root/'child.json')
        for change in ({'private':'untrusted'},{'resources_unproven':True},{'ready':None},
                       {'error':'DO-NOT-PUBLISH'},{'process':{'pid':True}}):
            changed=deepcopy(value);changed['helper_open_lifetime'].update(change)
            self.assertFalse(admit_private_json_result(changed,self.root,self.fixture.guardian,self.fixture.deadline,child,
                                                       helper_admission=self.context,helper_open=self.open))

    def test_observer_context_and_exact_open_body_are_bound_before_any_launch(self):
        self.assertEqual(validate_helper_open_request(self.request,self.open,self.context),self.open)
        for change in ({'source':'/another/image'},{'mountpoint':'/another/mnt'},{'allow_degraded':True},
                       {'volume_type':'auto'},{'extra':'arbitrary'},{'action':'create'}):
            with self.assertRaises(ValueError):validate_helper_open_request(self.request|change,self.open,self.context)
        with patch('subprocess.Popen',side_effect=AssertionError('must refuse before launch')) as launched:
            with self.assertRaises(ValueError):
                execute_private_json(['/usr/lib/lurker/bin/lurker-helper','run'],self.root,{},self.root/'not-created',10,
                    self.fixture.deadline,request=self.request|{'source':'/another/image'},python=sys.executable,
                    tools_archive='/not-read.zip',tools_sha256='b'*64,helper_admission=self.context,helper_open=self.open)
            launched.assert_not_called()


    def test_mixed_observers_or_missing_installed_admission_refuse_before_launch(self):
        create={'schema':1,'image':self.open['image']}
        with patch('subprocess.Popen',side_effect=AssertionError('must refuse before launch')) as launched:
            for options in ({'helper_admission':self.context,'helper_create':create,'helper_open':self.open},
                            {'helper_open':self.open}):
                with self.assertRaises(ValueError):
                    execute_private_json(['/usr/lib/lurker/bin/lurker-helper','run'],self.root,{},self.root/'not-created',10,
                        self.fixture.deadline,request=self.request,python=sys.executable,
                        tools_archive='/not-read.zip',tools_sha256='b'*64,**options)
            launched.assert_not_called()
        intent=read_json(self.root/'intent.json');intent['helper_create']=create;atomic_json(self.root/'intent.json',intent)
        with self.assertRaises(ValueError):serve(self.root,self.data,self.credentials)
        self.assertEqual(self.fixture.children,[]);self.assertEqual(self.fixture.written,b'')


if __name__=='__main__':unittest.main()
