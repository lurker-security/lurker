"""Real pipe controls for the observer client, without installed-product credit."""

from datetime import timedelta
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.interfaces.helper_create_client import HelperCreateObserverClient,validate_helper_create_context
from lurker_lab.suites.linux.linux_storage_fixture import STORAGE_FIXTURE_BASE
from interfaces.test_helper_create_facts import observer_facts


class HelperCreateClientControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.context,self.ready,self.completed=observer_facts();self.mode='complete';self.processes=[];self.counter=0
        self.guardian,self.launcher=self.ready['guardian'],self.ready['launcher']
        self.create={'schema':1,'image':STORAGE_FIXTURE_BASE+'/'+'a'*32+'/source/image'}
        self.deadline=utc_text(utc_now()+timedelta(seconds=3))
        module='lurker_lab.suites.interfaces.helper_create_client.'
        self.enterContext(patch(module+'linux_process_identity',return_value=self.guardian))
        self.enterContext(patch(module+'administrator_python',return_value=sys.executable))
        self.enterContext(patch(module+'root_path',side_effect=lambda value:value))
        popen=subprocess.Popen
        def launch(argv,**options):
            if argv[0]=='/bin/ps':return popen(argv,**options)
            self.assertEqual(argv[1:7],['-n',sys.executable,'-I','-S','-B','-c'])
            self.assertNotIn('import lurker_lab',argv[7])
            fixture={'ready':self.ready,'completed':self.completed,'mode':self.mode}
            code='''import json,sys,time
fixture=json.loads('''+repr(json.dumps(fixture))+''')
packet=json.loads(sys.stdin.buffer.readline());ready=fixture['ready'];ready['deadline']=packet['deadline']
if fixture['mode']=='bad-ready':ready['observer']['start_ticks']=True
print(json.dumps(ready),flush=True)
if fixture['mode']=='refuse':
 print(json.dumps({'schema':1,'state':'refused','private':'DO-NOT-PUBLISH'}),flush=True)
 sys.stdin.buffer.read();raise SystemExit(1)
control=json.loads(sys.stdin.buffer.readline())
if control!={'schema':1,'action':'finish'}:raise SystemExit(2)
if fixture['mode']=='pending':time.sleep(0.3);raise SystemExit(1)
if fixture['mode']=='bad-proof':fixture['completed']['observation']['source']['inode']=999
if fixture['mode']=='stderr':sys.stderr.write('DO-NOT-PUBLISH');sys.stderr.flush()
print(json.dumps(fixture['completed']),flush=True)
'''
            process=popen([sys.executable,'-I','-S','-B','-c',code],**options);self.processes.append(process)
            return process
        self.enterContext(patch(module+'subprocess.Popen',side_effect=launch))
        self.addCleanup(self.drain)

    def drain(self):
        for process in self.processes:
            if not process.stdin.closed:process.stdin.close()
            process.stdin=None
            for name in ('stdout','stderr'):
                if getattr(process,name).closed:setattr(process,name,None)
            process.communicate(timeout=2)

    def client(self):
        self.counter+=1;root=self.root/str(self.counter);root.mkdir(mode=0o700)
        return HelperCreateObserverClient(self.context,self.create,root,self.deadline,self.guardian,self.launcher)

    def test_original_ready_finish_retirement_and_process_exit_are_all_required(self):
        client=self.client();self.assertEqual(client.start()['scope'],'helper-create-observer-ready')
        self.assertFalse(client.valid());self.assertTrue(client.active())
        self.assertTrue(client.finish(caller_reaped=True,output_eof=True));self.assertTrue(client.valid())
        facts=client.observation();self.assertTrue(facts['valid']);self.assertFalse(facts['resources_unproven'])
        self.assertFalse(facts['retirement']['create_success_proven']);client.wait();self.assertEqual(client.active(),[])
        with self.assertRaises(ValueError):client.start()
        with self.assertRaises(ValueError):client.finish(caller_reaped=True,output_eof=True)

    def test_finish_before_caller_reaping_or_output_eof_sends_no_control(self):
        client=self.client();client.start()
        for reaped,eof in ((False,True),(True,False),(1,True)):
            with self.assertRaises(ValueError):client.finish(caller_reaped=reaped,output_eof=eof)
            self.assertFalse(client.finish_sent)
        self.assertTrue(client.finish(caller_reaped=True,output_eof=True));client.wait()

    def test_foreign_readiness_never_admits_private_helper_input(self):
        self.mode='bad-ready';client=self.client()
        with self.assertRaises(ValueError):client.start()
        self.assertIsNone(client.ready);self.assertFalse(client.observation()['valid']);client.wait()
        self.assertTrue(client.observation()['resources_unproven'])

    def test_invalid_retirement_or_stderr_is_withheld_and_never_becomes_success(self):
        for mode in ('bad-proof','stderr'):
            with self.subTest(mode=mode):
                self.mode=mode;client=self.client();client.start()
                self.assertFalse(client.finish(caller_reaped=True,output_eof=True));client.wait()
                self.assertFalse(client.observation()['valid']);self.assertIsNone(client.observation()['retirement'])
                self.assertNotIn('DO-NOT-PUBLISH',json.dumps(client.observation()))

    def test_first_refusal_is_preserved_after_natural_process_completion(self):
        self.mode='refuse';client=self.client()
        try:client.start()
        except ValueError:pass
        client.poll(0.1);self.assertIsNotNone(client.failure);first=client.failure
        self.assertFalse(client.finish(caller_reaped=True,output_eof=True));client.wait()
        self.assertEqual(client.failure,first);self.assertIsNone(client.observation()['retirement'])
        self.assertNotIn('DO-NOT-PUBLISH',json.dumps(client.observation()))

    def test_deadline_does_not_close_a_live_original_observer_or_publish_late_success(self):
        self.mode='pending';self.deadline=utc_text(utc_now()+timedelta(seconds=1.1));client=self.client();client.start()
        # The fixture ends naturally after0.3s; a forced expired deadline must
        # refuse completion without terminating or replacing that original child.
        client.deadline=utc_now()-timedelta(seconds=1)
        self.assertFalse(client.finish(caller_reaped=True,output_eof=True));self.assertIsNotNone(client.failure)
        first=client.failure;client.wait();self.assertEqual(client.failure,first);self.assertFalse(client.valid())

    def test_create_context_is_fixed_and_cannot_contain_a_credential_or_arbitrary_target(self):
        original=dict(self.create);frozen=validate_helper_create_context(original);original['image']='/other'
        self.assertEqual(frozen,self.create)
        for change in ({'schema':True},{'passphrase':'private'},{'image':'/dev/sda'},
                       {'image':self.create['image']+'/..'},{'image':'relative'}):
            with self.assertRaises(ValueError):validate_helper_create_context(self.create|change)

    def test_an_existing_original_launch_journal_cannot_be_replaced_by_another_client(self):
        client=self.client();client.start();count=len(self.processes)
        replacement=HelperCreateObserverClient(self.context,self.create,client.root,self.deadline,self.guardian,self.launcher)
        with self.assertRaises(ValueError):replacement.start()
        self.assertEqual(len(self.processes),count)
        self.assertTrue(client.finish(caller_reaped=True,output_eof=True));client.wait()

    def test_missing_native_birth_keeps_the_original_process_for_draining_without_input(self):
        client=self.client()
        with patch('lurker_lab.suites.interfaces.helper_create_client.process_identity',return_value=None):
            with self.assertRaises(ValueError):client.start()
        self.assertIsNotNone(client.process);self.assertIsNone(client.ready)
        first=client.failure;client.wait();self.assertEqual(client.failure,first);self.assertFalse(client.valid())

    def test_refusal_diagnostic_keeps_only_fixed_error_location_and_preserves_the_first_record(self):
        client=self.client()
        frame={'schema':1,'state':'refused','error_type':'NameError','error':'helper observer original lifetime is unproven',
               'retained':False,'resources_unproven':True,'pending':[],
               'failure_site':{'function':'discover_helper_create_invocation','line':17}}
        for change in ({'private':'DO-NOT-PUBLISH'},{'error':'DO-NOT-PUBLISH'},
                       {'failure_site':{'function':'DO-NOT-PUBLISH','line':17}},{'error_type':'DO-NOT-PUBLISH'}):
            client._record_refusal(frame|change)
        path=client.root/'create-observer-refusal.json';self.assertFalse(path.exists())
        client._record_refusal(frame);first=path.read_bytes()
        self.assertEqual(json.loads(first),{'schema':1,'state':'refused','error_type':'NameError','failure_site':frame['failure_site']})
        client._record_refusal(frame|{'error_type':'ValueError'});self.assertEqual(path.read_bytes(),first)
        self.assertNotIn('pending',first.decode());self.assertIsNone(client.ready);self.assertFalse(client.valid())


if __name__=='__main__':unittest.main()
