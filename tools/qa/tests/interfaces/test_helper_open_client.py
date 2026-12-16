"""Exercise original open-observer pipes; fixtures provide no product credit."""

from datetime import timedelta
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces.helper_open_client import HelperOpenObserverClient, validate_helper_open_request
from lurker_lab.suites.storage.storage_commands import storage_helper_request
from interfaces.test_helper_open_facts import open_observer_facts


class HelperOpenClientControls(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.context,self.opening,self.ready,self.completed=open_observer_facts();self.mode='complete';self.processes=[]
        self.guardian,self.launcher=self.ready['guardian'],self.ready['launcher'];self.deadline=utc_text(utc_now()+timedelta(seconds=3))
        module='lurker_lab.suites.interfaces.helper_create_client.'
        self.enterContext(patch(module+'linux_process_identity',return_value=self.guardian))
        self.enterContext(patch(module+'administrator_python',return_value=sys.executable))
        self.enterContext(patch(module+'root_path',side_effect=lambda value:value))
        popen=subprocess.Popen
        def launch(argv,**options):
            if argv[0]=='/bin/ps':return popen(argv,**options)
            self.assertIn('class HelperOpenLifetime(',argv[7]);self.assertNotIn('import lurker_lab',argv[7])
            fixture={'ready':self.ready,'completed':self.completed,'mode':self.mode}
            code='''import json,sys
fixture=json.loads('''+repr(json.dumps(fixture))+''')
packet=json.loads(sys.stdin.buffer.readline());ready=fixture['ready'];ready['deadline']=packet['deadline']
if packet['request']['source']!=fixture['completed']['observation']['source']:raise SystemExit(2)
if fixture['mode']=='bad-ready':ready['scope']='helper-create-observer-ready'
print(json.dumps(ready),flush=True)
control=sys.stdin.buffer.readline()
if not control:raise SystemExit(1)
if json.loads(control)!={'schema':1,'action':'finish'}:raise SystemExit(2)
if fixture['mode']=='bad-proof':fixture['completed']['observation']['phase']=2
if fixture['mode']=='stderr':sys.stderr.write('DO-NOT-PUBLISH');sys.stderr.flush()
print(json.dumps(fixture['completed']),flush=True)
'''
            process=popen([sys.executable,'-I','-S','-B','-c',code],**options);self.processes.append(process);return process
        self.enterContext(patch(module+'subprocess.Popen',side_effect=launch));self.addCleanup(self.drain)

    def drain(self):
        for process in self.processes:
            if not process.stdin.closed:process.stdin.close()
            process.stdin=None
            for name in ('stdout','stderr'):
                if getattr(process,name).closed:setattr(process,name,None)
            process.communicate(timeout=2)

    def client(self):
        root=self.root/str(len(list(self.root.iterdir())));root.mkdir(mode=0o700)
        return HelperOpenObserverClient(self.context,self.opening,root,self.deadline,self.guardian,self.launcher)

    def test_fixed_open_readiness_and_original_retirement_are_both_required(self):
        client=self.client();self.assertEqual(client.start()['scope'],'helper-open-observer-ready')
        self.assertFalse(client.valid());self.assertTrue(client.active())
        for reaped,eof in ((False,True),(True,False)):
            with self.assertRaises(ValueError):client.finish(caller_reaped=reaped,output_eof=eof)
        self.assertTrue(client.finish(caller_reaped=True,output_eof=True));client.wait()
        self.assertFalse(client.observation()['retirement']['mounted_source_proven'])
        launch=json.loads((client.root/'open-observer-launch.json').read_text())
        self.assertEqual(launch['request']['source'],self.opening['source']);self.assertEqual(launch['request']['phase'],0)
        self.assertNotIn('passphrase',json.dumps(launch));self.assertTrue((client.root/'open-observer-eventual.json').is_file())

    def test_create_readiness_does_not_authorize_open_input(self):
        self.mode='bad-ready';client=self.client()
        with self.assertRaises(ValueError):client.start()
        client.wait();self.assertIsNone(client.ready);self.assertFalse(client.valid())

    def test_changed_phase_or_private_stderr_cannot_publish_retirement(self):
        for mode in ('bad-proof','stderr'):
            with self.subTest(mode=mode):
                self.mode=mode;client=self.client();client.start()
                self.assertFalse(client.finish(caller_reaped=True,output_eof=True));client.wait()
                self.assertIsNone(client.observation()['retirement']);self.assertNotIn('DO-NOT-PUBLISH',json.dumps(client.observation()))

    def test_original_launch_journal_cannot_be_replaced(self):
        client=self.client();client.start()
        replacement=HelperOpenObserverClient(self.context,self.opening,client.root,self.deadline,self.guardian,self.launcher)
        with self.assertRaises(ValueError):replacement.start()
        self.assertEqual(len(self.processes),1);self.assertTrue(client.finish(caller_reaped=True,output_eof=True));client.wait()

    def test_request_binds_each_phase_to_its_exact_source_and_mountpoint(self):
        mountpoint=str(PurePosixPath(self.opening['image']).parents[1]/'mnt')
        for phase,action in enumerate(('open-write','open-append','open-verify')):
            opening=self.opening|{'phase':phase}
            request=storage_helper_request('debian',action,opening['image'],mountpoint,b'fixed-test-passphrase')
            self.assertEqual(validate_helper_open_request(request,opening,self.context),opening)
            for change in ({'source':'/other/image'},{'mountpoint':'/other/mnt'},{'allow_degraded':True},
                           {'privilege_mode':'unprivileged'},{'force':True},{'passphrase':'short'},
                           {'volume_type':'auto' if phase==0 else 'luks'}):
                with self.subTest(phase=phase,change=change),self.assertRaises(ValueError):
                    validate_helper_open_request(request|change,opening,self.context)

    def test_foreign_source_owner_is_refused_before_process_launch(self):
        self.opening['source']['uid']+=1
        with self.assertRaises(ValueError):self.client()
        self.assertEqual(self.processes,[])


if __name__=='__main__':unittest.main()
