"""Exercise the real metadata pipe with a scripted lifetime-control fixture."""

from datetime import datetime,timedelta,timezone
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

from lurker_lab.suites.linux.linux_helper_create_observer import administrator_helper_create_observer_source


CONTROL_LIFETIME='''
class HelperCreateLifetime:
 def __init__(self,request):
  self.request=request;self.observer={'pid':999};self.phase='format';self.mode=request.get('mode','complete')
 def advance(self):
  if self.mode=='refuse':raise ValueError('PRIVATE-CONTROL-MARKER')
  self.phase='format' if self.mode=='pending' else 'complete'
  return self.phase=='complete'
 def finish(self):
  if self.phase!='complete':raise ValueError('missing original phase')
  return {'scope':'scripted-transport-control','create_success_proven':False}
 def pending(self):return [{'role':'format','pid':888}] if self.mode=='refuse' else []
 def wait(self):pass
'''


class HelperCreateObserverChannelControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)

    def start(self,mode='complete',seconds=2,packet_change=None,initial=None):
        source=administrator_helper_create_observer_source()
        prefix,entry=source.rsplit('\ntry:\n packet=',1)
        # Only the channel is under test here. This fixture does not stand in
        # for an installed helper, native policy proof, or product acceptance.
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
        packet.update(packet_change or {})
        process.stdin.write(initial if initial is not None else json.dumps(packet).encode()+b'\n');process.stdin.flush()
        return process,packet

    def frame(self,process):
        self.assertTrue(select.select([process.stdout],[],[],2)[0],'observer did not publish its bounded frame')
        return json.loads(process.stdout.readline())

    def finish(self,process,control=None):
        process.stdin.write(control if control is not None else b'{"schema":1,"action":"finish"}\n');process.stdin.flush()

    def test_ready_precedes_finish_and_only_fixed_metadata_is_published(self):
        process,packet=self.start();ready=self.frame(process)
        self.assertEqual((ready['state'],ready['scope']),('ready','helper-create-observer-ready'))
        self.assertEqual(ready['guardian'],{'pid':72});self.assertEqual(ready['launcher'],{'pid':73})
        self.assertEqual(ready['deadline'],packet['deadline'])
        self.finish(process);completed=self.frame(process);self.assertEqual(process.wait(timeout=2),0)
        self.assertEqual(completed['state'],'completed');self.assertFalse(completed['resources_unproven'])
        self.assertFalse(completed['observation']['create_success_proven'])
        self.assertEqual((process.stdout.read(),process.stderr.read()),(b'',b''));self.assertEqual(list(self.root.iterdir()),[])

    def test_unknown_or_duplicate_control_fields_cannot_finish_the_original_observation(self):
        for control in (b'{"schema":1,"action":"finish","command":"arbitrary"}\n',
                        b'{"schema":1,"action":"finish","action":"finish"}\n',
                        b'{"schema":true,"action":"finish"}\n',b'{"schema":1,"action":"stop"}\n'):
            with self.subTest(control=control):
                process,_=self.start();self.assertEqual(self.frame(process)['state'],'ready')
                self.finish(process,control);result=self.frame(process)
                self.assertEqual(result['state'],'refused');self.assertTrue(result['resources_unproven'])
                self.assertEqual(process.wait(timeout=2),1);self.assertEqual(process.stderr.read(),b'')

    def test_early_finish_or_pipe_eof_cannot_turn_a_missed_phase_into_completion(self):
        for eof in (False,True):
            process,_=self.start(mode='pending');self.assertEqual(self.frame(process)['state'],'ready')
            if eof:process.stdin.close()
            else:self.finish(process)
            result=self.frame(process);self.assertEqual(result['state'],'refused');self.assertTrue(result['resources_unproven'])
            self.assertEqual(process.wait(timeout=2),1)

    def test_timeout_without_finish_is_a_fixed_first_result(self):
        process,_=self.start(mode='pending',seconds=0.15);self.assertEqual(self.frame(process)['state'],'ready')
        result=self.frame(process);self.assertEqual(result['state'],'timeout');self.assertTrue(result['resources_unproven'])
        self.assertEqual(process.wait(timeout=2),1);self.assertEqual((process.stdout.read(),process.stderr.read()),(b'',b''))

    def test_first_failure_and_later_natural_drain_are_separate_frames(self):
        process,_=self.start(mode='refuse');self.assertEqual(self.frame(process)['state'],'ready')
        first=self.frame(process);eventual=self.frame(process)
        self.assertEqual(first['state'],'refused');self.assertTrue(first['retained']);self.assertTrue(first['resources_unproven'])
        self.assertEqual(first['pending'],[{'role':'format','pid':888}])
        self.assertEqual(first['error_type'],'ValueError')
        self.assertEqual(first['failure_site']['function'],'advance')
        self.assertIs(type(first['failure_site']['line']),int)
        self.assertEqual(eventual,{'schema':1,'state':'eventual','original_handles_terminal':True})
        self.assertNotIn('PRIVATE-CONTROL-MARKER',json.dumps([first,eventual]))
        self.assertEqual(process.wait(timeout=2),1);self.assertEqual(process.stderr.read(),b'')

    def test_invalid_initial_fields_deadline_and_oversized_frames_refuse_before_ready(self):
        for change in ({'schema':True},{'command':'arbitrary'},{'deadline':'invalid'},
                       {'deadline':(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat().replace('+00:00','Z')}):
            with self.subTest(change=change):
                process,_=self.start(packet_change=change);self.assertEqual(self.frame(process)['state'],'refused')
                self.assertEqual(process.wait(timeout=2),1);self.assertEqual(process.stderr.read(),b'')
        process,_=self.start(initial=b'x'*32769)
        self.assertEqual(self.frame(process)['state'],'refused');self.assertEqual(process.wait(timeout=2),1)


class FrozenObserverControls(unittest.TestCase):
    def test_original_frozen_program_refuses_unknown_input_without_sdk_imports_or_files(self):
        source=administrator_helper_create_observer_source();compile(source,'<helper-create-observer>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','os.kill','os.fork','LOOP_CONFIGURE'):
            self.assertNotIn(forbidden,source)
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],cwd=directory,input=b'{}\n',capture_output=True)
            self.assertEqual((result.returncode,result.stderr),(1,b''));self.assertEqual(json.loads(result.stdout)['state'],'refused')
            self.assertEqual(list(Path(directory).iterdir()),[])


if __name__=='__main__':unittest.main()
