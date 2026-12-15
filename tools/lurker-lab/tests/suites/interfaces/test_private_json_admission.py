"""Real private input pipes with synthetic installed admission; no product executes."""

from datetime import timedelta
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json,read_json
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.suites.interfaces.private_json_facts import admit_private_json_result
from lurker_lab.suites.interfaces.private_json import execute_private_json
from lurker_lab.suites.interfaces.private_json_worker import helper_input,serve
from storage.test_storage_helper_input import input_context,input_proof


@unittest.skipUnless(platform.system()=='Linux','real Linux native process metadata is required')
class PrivateJsonAdmissionControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.guardian={'pid':os.getpid(),'signature':process_identity(os.getpid(),'UTC'),'signature_tz':'UTC'}
        self.deadline=utc_text(utc_now()+timedelta(seconds=10));self.context=input_context()
        self.context['lock']['boot']=linux_process_identity(os.getpid())['boot']
        self.request={'action':'mount','passphrase':'Private-Admission-Secret-47119'}
        self.data,self.credentials=helper_input(self.request);self.written=bytearray();self.children=[];self.inspectors=[]
        atomic_json(self.root/'launcher.json',self.guardian)
        atomic_json(self.root/'intent.json',{'schema':1,'argv':['/usr/lib/lurker/bin/lurker-helper','run'],
                    'cwd':str(self.root),'environment':{'PATH':'/usr/bin:/bin','LC_ALL':'C','TZ':'UTC'},
                    'deadline':self.deadline,'helper_admission':self.context})
        original_popen=subprocess.Popen;original_write=os.write;self.pipe=None
        def launch(argv,**options):
            if argv[-2:]!=['/usr/lib/lurker/bin/lurker-helper','run']:return original_popen(argv,**options)
            program='import json,sys;data=sys.stdin.buffer.read();print(json.dumps({"ok":bool(data),"logs":[],"error":None}))'
            process=original_popen(argv[:-2]+[sys.executable,'-I','-S','-B','-c',program],**options)
            self.pipe=process.stdin.fileno();self.children.append(process);return process
        def write(fd,data):
            count=original_write(fd,data)
            if fd==self.pipe:self.written.extend(data[:count])
            return count
        self.enterContext(patch('lurker_lab.suites.interfaces.private_json_worker.subprocess.Popen',side_effect=launch))
        self.enterContext(patch('os.write',side_effect=write))
        parent=self
        class Authority:
            def __init__(self,context,root,deadline):self.context=context;self.proof=None
            def admit(self,guardian,child):
                parent.admission(guardian,child)
                self.proof=input_proof(guardian,child)|{'boot':context_boot()};return self.proof
            def active(self):
                return [{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'}
                        for process in parent.inspectors if process.poll() is None]
            def wait(self):
                for process in parent.inspectors:process.wait()
        def context_boot():return parent.context['lock']['boot']
        self.enterContext(patch('lurker_lab.suites.interfaces.private_json_worker.LinuxHelperInputAuthority',Authority))
        self.admission=lambda guardian,child:None
        self.start_inspector=lambda:original_popen([sys.executable,'-I','-S','-B','-c','import time;time.sleep(0.25)'],
                                                  stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def assert_private_and_terminal(self):
        self.assertTrue(all(process.poll() is not None for process in self.children+self.inspectors))
        self.assertTrue((self.root/'child-terminal.json').is_file())
        for path in self.root.rglob('*'):
            if path.is_file():self.assertNotIn(self.credentials[0],path.read_bytes(),str(path))

    def result(self):
        value=read_json(self.root/'result.json');child=read_json(self.root/'child.json')
        self.assertTrue(admit_private_json_result(value,self.root,self.guardian,self.deadline,child,helper_admission=self.context))
        return value

    def test_successful_admission_precedes_every_request_byte_on_the_original_pipe(self):
        def admit(guardian,child):
            self.assertEqual(self.written,b'');self.assertEqual(child['ppid'],guardian['pid'])
        self.admission=admit;serve(self.root,self.data,self.credentials);value=self.result()
        self.assertEqual(bytes(self.written),self.data);self.assertTrue(value['protocol_valid']);self.assertTrue(value['response']['ok'])
        self.assertEqual(value['helper_input']['child']['pid'],value['process']['pid'])
        child=read_json(self.root/'child.json')
        for changed in ({'helper_input':None},{'helper_input_processes':[{'pid':True}]},
                        {'helper_input':value['helper_input']|{'extra':'untrusted'}}):
            self.assertFalse(admit_private_json_result(value|changed,self.root,self.guardian,self.deadline,child,
                                                       helper_admission=self.context))
        self.assert_private_and_terminal()

    def test_refused_admission_sends_no_request_during_observation_or_final_draining(self):
        def refuse(*args):raise ValueError('synthetic installed admission refusal')
        self.admission=refuse;serve(self.root,self.data,self.credentials);value=self.result()
        self.assertEqual((self.written,value['input_complete'],value['protocol_valid']),(b'',False,False))
        self.assertEqual(value['protocol_error'],'helper-input-refused');self.assertIsNone(value['helper_input'])
        self.assert_private_and_terminal()

    def test_unexpected_admission_exception_still_withholds_input_and_reaps_only_original_child(self):
        def broken(*args):raise AttributeError('synthetic harness defect')
        self.admission=broken
        with self.assertRaises(AttributeError):serve(self.root,self.data,self.credentials)
        self.assertEqual(self.written,b'');self.assertFalse((self.root/'result.json').exists());self.assert_private_and_terminal()

    def test_live_original_inspector_is_retained_without_replacing_the_first_failed_observation(self):
        def unavailable(*args):
            self.inspectors.append(self.start_inspector());raise RuntimeError('synthetic native observation timeout')
        self.admission=unavailable;serve(self.root,self.data,self.credentials);value=self.result()
        self.assertEqual(self.written,b'');self.assertTrue(value['retained']);self.assertEqual(len(value['helper_input_processes']),1)
        self.assertEqual(value['helper_input_processes'][0]['pid'],self.inspectors[0].pid)
        self.assertEqual(read_json(self.root/'eventual.json')['exit'],0);self.assertEqual(read_json(self.root/'result.json'),value)
        self.assert_private_and_terminal()


class PrivateJsonAdmissionEnvelopeControls(unittest.TestCase):
    def test_mutable_argv_foreign_uid_and_credentials_in_context_refuse_before_any_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary,patch('subprocess.Popen',side_effect=AssertionError('must refuse before dispatch')) as launched:
            root=Path(temporary).resolve()/'operation';context=input_context()
            for argv,changed,secret in ((['/mutable/helper','run'],context,'Private-Envelope-Secret-47119'),
                                        (['/usr/lib/lurker/bin/lurker-helper','run'],context|{'lock':context['lock']|{'uid':os.getuid()+1}},'Private-Envelope-Secret-47119'),
                                        (['/usr/lib/lurker/bin/lurker-helper','run'],context,context['helper_sha256'])):
                with self.assertRaises(ValueError):
                    execute_private_json(argv,temporary,{},root,10,utc_text(utc_now()+timedelta(seconds=30)),
                                         request={'action':'mount','passphrase':secret},python=sys.executable,
                                         tools_archive='/not-read.zip',tools_sha256='a'*64,helper_admission=changed)
                self.assertFalse(root.exists())
            launched.assert_not_called()
