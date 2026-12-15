"""Exercise the open metadata pipe without substituting for installed acceptance."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

from lurker_lab.suites.linux.linux_helper_open_observer import administrator_helper_open_observer_source


CONTROL_LIFETIME='''
class HelperOpenLifetime:
 def __init__(self,request):
  self.request=request;self.observer={'pid':999};self.mode=request.get('mode','complete');self.seen=False
 def advance(self):
  if self.mode=='refuse':raise ValueError('PRIVATE-CONTROL-MARKER')
  self.seen=self.mode=='complete'
  return self.seen
 def finish(self):
  if not self.seen:raise ValueError('missing original source lease')
  return {'scope':'scripted-open-transport-control','mounted_source_proven':False}
 def pending(self):return [{'role':'lease','pid':888}] if self.mode=='refuse' else []
 def wait(self):pass
'''


class HelperOpenObserverChannelControls(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))

    def start(self,mode='complete',seconds=2,initial=None):
        prefix,entry=administrator_helper_open_observer_source().rsplit('\ntry:\n packet=',1)
        source=prefix+'\n'+CONTROL_LIFETIME+'\ntry:\n packet='+entry
        process=subprocess.Popen([sys.executable,'-I','-S','-B','-c',source],cwd=self.root,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        def cleanup():
            if process.poll() is None:process.terminate()
            process.wait(timeout=2)
            for stream in (process.stdin,process.stdout,process.stderr):stream.close()
        self.addCleanup(cleanup)
        packet={'schema':1,'request':{'guardian':{'pid':72},'launcher':{'pid':73},'mode':mode},
            'deadline':(datetime.now(timezone.utc)+timedelta(seconds=seconds)).isoformat().replace('+00:00','Z')}
        process.stdin.write(initial if initial is not None else json.dumps(packet).encode()+b'\n');process.stdin.flush()
        return process,packet

    def frame(self,process):
        self.assertTrue(select.select([process.stdout],[],[],2)[0],'open observer did not publish its bounded frame')
        return json.loads(process.stdout.readline())

    def finish(self,process,control=b'{"schema":1,"action":"finish"}\n'):
        process.stdin.write(control);process.stdin.flush()

    def test_open_readiness_precedes_fixed_completion_and_mount_proof_is_separate(self):
        process,packet=self.start();ready=self.frame(process)
        self.assertEqual((ready['state'],ready['scope']),('ready','helper-open-observer-ready'))
        self.assertEqual(ready['deadline'],packet['deadline']);self.finish(process)
        completed=self.frame(process);self.assertEqual(process.wait(timeout=2),0)
        self.assertEqual(completed['state'],'completed');self.assertFalse(completed['resources_unproven'])
        self.assertFalse(completed['observation']['mounted_source_proven'])
        self.assertEqual((process.stdout.read(),process.stderr.read()),(b'',b''))

    def test_missed_source_lease_cannot_become_completion(self):
        process,_=self.start('pending');self.assertEqual(self.frame(process)['state'],'ready');self.finish(process)
        first=self.frame(process);self.assertEqual(first['state'],'refused');self.assertTrue(first['resources_unproven'])
        self.assertEqual(process.wait(timeout=2),1)

    def test_timeout_and_invalid_finish_are_failures(self):
        process,_=self.start('pending',seconds=0.15);self.assertEqual(self.frame(process)['state'],'ready')
        self.assertEqual(self.frame(process)['state'],'timeout');self.assertEqual(process.wait(timeout=2),1)
        process,_=self.start();self.assertEqual(self.frame(process)['state'],'ready')
        self.finish(process,b'{"schema":1,"action":"finish","command":"arbitrary"}\n')
        self.assertEqual(self.frame(process)['state'],'refused');self.assertEqual(process.wait(timeout=2),1)

    def test_first_failure_is_separate_from_eventual_original_handle_drain(self):
        process,_=self.start('refuse');self.assertEqual(self.frame(process)['state'],'ready')
        first=self.frame(process);eventual=self.frame(process)
        self.assertEqual(first['state'],'refused');self.assertTrue(first['retained']);self.assertTrue(first['resources_unproven'])
        self.assertEqual(first['pending'],[{'role':'lease','pid':888}])
        self.assertEqual(eventual,{'schema':1,'state':'eventual','original_handles_terminal':True})
        self.assertNotIn('PRIVATE-CONTROL-MARKER',json.dumps([first,eventual]))
        self.assertEqual(process.wait(timeout=2),1)

    def test_initial_packet_cannot_choose_another_observer_or_ready_scope(self):
        for key,value in (('scope','helper-create'),('lifetime','arbitrary')):
            initial=json.dumps({'schema':1,'request':{},'deadline':'2099-01-01T00:00:00Z',key:value}).encode()+b'\n'
            process,_=self.start(initial=initial);self.assertEqual(self.frame(process)['state'],'refused')
            self.assertEqual(process.wait(timeout=2),1)

    def test_frozen_program_refuses_unknown_input_without_sdk_imports_or_files(self):
        source=administrator_helper_open_observer_source();compile(source,'<helper-open-observer>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','os.kill','os.fork','LOOP_CONFIGURE'):
            self.assertNotIn(forbidden,source)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],cwd=self.root,input=b'{}\n',capture_output=True)
        self.assertEqual((result.returncode,result.stderr),(1,b''));self.assertEqual(json.loads(result.stdout)['state'],'refused')
        self.assertEqual(list(self.root.iterdir()),[])


if __name__=='__main__':unittest.main()
