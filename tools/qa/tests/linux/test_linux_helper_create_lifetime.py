"""Original lifetime sequencing controls; no installed Lurker is executed here."""

import select
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux import linux_helper_create_lifetime as lifetime
from lurker_lab.suites.linux import linux_helper_lifetime as handles


class HelperCreateLifetimeControls(unittest.TestCase):
    def setUp(self):
        self.owner={'uid':1000,'boot':'original'}
        self.guardian={'pid':72,'ppid':71,'uids':[1000]*4,'boot':'original','namespaces':{},'state':'S','start_ticks':100}
        self.launcher=self.guardian|{'pid':73,'ppid':72,'start_ticks':101}
        self.workflow=self.launcher|{'pid':74,'ppid':73,'uids':[0]*4,'start_ticks':102}
        self.format=self.workflow|{'pid':75,'ppid':74,'start_ticks':103}
        self.initialize=self.format|{'pid':76,'start_ticks':104}
        self.observer=self.workflow|{'pid':90,'ppid':89,'start_ticks':110}
        self.processes={p['pid']:p for p in (self.guardian,self.launcher,self.workflow,self.format,self.initialize,self.observer)}
        self.source={'device':2049,'inode':17,'mode':0o100600,'uid':0,'gid':0,'links':1,'bytes':536870912}
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','guardian':self.guardian,
                      'launcher':self.launcher,'helper_sha256':'a'*64}
        self.terminal=set();self.registered=set();self.present=set();self.pending_phase=set()
        self.enterContext(patch('os.getuid',return_value=0));self.enterContext(patch('os.geteuid',return_value=0))
        self.enterContext(patch('os.getpid',return_value=90))
        self.enterContext(patch.object(handles,'guard_owner',return_value=self.owner))
        self.enterContext(patch.object(handles,'linux_process_identity',side_effect=lambda pid:self.processes[pid]))
        self.enterContext(patch.object(handles,'linux_original_ancestry',return_value=[self.observer,self.guardian]))
        self.enterContext(patch.object(handles,'trusted_process_executable'))
        self.enterContext(patch.object(handles,'linux_helper_run_role',return_value=True))
        self.pidfd=self.enterContext(patch('os.pidfd_open',side_effect=lambda pid,flags:pid+1000,create=True))
        self.close=self.enterContext(patch('os.close'))
        self.poller=self.enterContext(patch('select.poll')).return_value
        self.poller.register.side_effect=lambda fd,event:self.registered.add(fd)
        self.poller.unregister.side_effect=lambda fd:self.registered.remove(fd)
        self.poller.poll.side_effect=lambda timeout:[(fd,select.POLLIN) for fd in sorted(self.registered&self.terminal)]
        self.witness=self.enterContext(patch.object(handles,'linux_root_observer_witness',side_effect=lambda fd,original,uid:
             {'schema':1,'observer':self.observer,'fd':fd,'pid':original['pid'],'expected_uid':uid}))
        self.enterContext(patch.object(lifetime,'guard_owner',return_value=self.owner))
        self.enterContext(patch.object(lifetime,'linux_root_observer_witness',side_effect=lambda *args:self.witness(*args)))
        self.query=self.enterContext(patch.object(lifetime,'discover_helper_create_invocation',side_effect=self.candidate))
        self.absence=self.enterContext(patch.object(lifetime,'linux_original_process_absence',side_effect=lambda original:
              {'pid':original['pid'],'original_absent':original['pid'] not in self.present}))

    def candidate(self,request):
        phase=request['phase']
        if phase in self.pending_phase:return None
        return {'workflow':self.workflow,'crypto':self.format if phase=='format' else self.initialize,
                'source':self.source,'policy':{'phase':phase},'invocation_policy_proven':True,'format_completion_proven':False}

    def complete(self):
        observer=lifetime.HelperCreateLifetime(self.request)
        self.assertFalse(observer.advance());self.terminal.add(1075)
        self.assertTrue(observer.advance());return observer

    def test_format_requires_its_original_terminal_handle_before_initialization_discovery(self):
        observer=lifetime.HelperCreateLifetime(self.request)
        self.pending_phase.add('format');self.assertFalse(observer.advance());self.assertEqual(observer.pending(),[])
        self.pending_phase.clear();self.assertFalse(observer.advance())
        self.assertEqual(observer.phase,'waiting-format');self.close.assert_not_called()
        self.query.reset_mock();self.assertFalse(observer.advance());self.query.assert_not_called()
        self.terminal.add(1075);self.assertTrue(observer.advance())
        for call in self.query.call_args_list:
            request=call.args[0]
            self.assertEqual(request['phase'],'initialize');self.assertEqual(request['workflow'],self.workflow)
            self.assertEqual(request['previous_format'],self.format);self.assertEqual(request['expected_source'],self.source)
        self.close.assert_not_called()

    def test_retirement_requires_every_original_role_and_keeps_create_success_unproven(self):
        observer=self.complete();self.terminal.update({1074,1076})
        proof=observer.finish()
        self.assertEqual(proof['scope'],'helper-create-original-roles-retired')
        self.assertEqual(set(proof['processes']),{'workflow','format','initialize'})
        self.assertEqual(set(proof['proofs']),{'format','initialize'})
        self.assertFalse(proof['create_success_proven']);self.assertTrue(proof['invocation_policy_proven'])
        self.assertEqual(observer.pending(),[]);self.assertEqual(self.registered,set())
        self.assertEqual({call.args[0] for call in self.close.call_args_list},{1074,1075,1076})
        self.assertEqual({call.args[0]['pid'] for call in self.absence.call_args_list},{73,74,75,76})

    def test_a_missed_phase_or_ended_caller_cannot_become_completion(self):
        observer=lifetime.HelperCreateLifetime(self.request);self.pending_phase.add('format')
        self.assertFalse(observer.advance());self.assertEqual(observer.phase,'format')
        self.processes[73]=self.launcher|{'state':'Z'}
        with self.assertRaises(ValueError):observer.advance()
        self.assertEqual(observer.proofs,{});self.absence.assert_not_called()

    def test_changed_candidate_after_capture_keeps_the_original_handle_for_natural_drain(self):
        original=self.candidate;count=0
        def query(request):
            nonlocal count
            count+=1;value=original(request)
            return value if count==1 else value|{'crypto':self.format|{'pid':77,'start_ticks':999}}
        self.query.side_effect=query;observer=lifetime.HelperCreateLifetime(self.request)
        with self.assertRaises(ValueError):observer.advance()
        self.assertEqual({row['pid'] for row in observer.pending()},{74,75})
        self.close.assert_not_called();self.terminal.update({1074,1075});observer.wait()
        self.assertEqual(observer.pending(),[]);self.assertEqual(observer.proofs,{})

    def test_witness_failure_keeps_the_original_unwitnessed_handle(self):
        observer=lifetime.HelperCreateLifetime(self.request);self.witness.side_effect=ValueError('unavailable witness')
        with self.assertRaises(ValueError):observer.advance()
        self.assertEqual(observer.pending()[0]['pid'],74);self.assertFalse(observer.pending()[0]['witness_bound'])
        self.close.assert_not_called();self.terminal.add(1074);observer.wait();self.assertEqual(observer.pending(),[])

    def test_source_or_workflow_rebinding_cannot_capture_a_new_initializer(self):
        observer=lifetime.HelperCreateLifetime(self.request);observer.advance();self.terminal.add(1075)
        value=self.candidate({'phase':'initialize'})
        self.query.side_effect=None;self.query.return_value=value|{'source':self.source|{'inode':18}}
        with self.assertRaises(ValueError):observer.advance()
        self.assertNotIn('initialize',observer.handles);self.assertEqual(observer.source,self.source)

    def test_zombie_absence_refusal_is_first_result_and_retirement_cannot_be_retried(self):
        observer=self.complete();self.terminal.update({1074,1076});self.present.add(75)
        with self.assertRaises(ValueError):observer.finish()
        self.assertFalse(observer.retirement['processes']['format']['original_absent'])
        count=self.absence.call_count;self.present.clear()
        with self.assertRaises(ValueError):observer.finish()
        self.assertEqual(self.absence.call_count,count);self.close.assert_not_called()
        observer.wait();self.assertFalse(observer.retirement['processes']['format']['original_absent'])

    def test_live_kernel_role_or_unreaped_original_caller_prevents_retirement(self):
        observer=self.complete()
        with self.assertRaises(ValueError):observer.finish()
        self.absence.assert_not_called();self.close.assert_not_called()
        self.terminal.update({1074,1076});observer.wait()
        self.terminal.clear();observer=self.complete();self.terminal.update({1074,1076});self.present.add(73)
        with self.assertRaises(ValueError):observer.finish()
        self.assertEqual(self.absence.call_count,1);self.assertIsNone(observer.retirement)

    def test_unknown_request_fields_or_changed_original_roles_refuse_before_opening_handles(self):
        for changed in ({'schema':True},{'command':'arbitrary'},{'helper_sha256':'bad'},
                        {'launcher':self.launcher|{'ppid':71}},{'guardian':self.guardian|{'uids':[0]*4}}):
            with self.assertRaises(ValueError):lifetime.HelperCreateLifetime(self.request|changed)
        self.pidfd.assert_not_called()


class FrozenLifetimeControls(unittest.TestCase):
    def test_frozen_primitives_have_no_sdk_import_or_process_mutation(self):
        source=lifetime.helper_create_lifetime_primitives_source();compile(source,'<helper-create-lifetime>','exec')
        self.assertLess(len(source.encode()),128*1024)
        namespace={};exec(source,namespace)
        for name in ('guard_owner','linux_process_identity','linux_original_ancestry','trusted_process_executable',
                     'linux_helper_run_role','linux_root_observer_witness','discover_helper_create_invocation',
                     'linux_original_process_absence'):
            self.assertTrue(callable(namespace[name]),name)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','os.kill','os.fork','LOOP_CONFIGURE'):
            self.assertNotIn(forbidden,source)
        with tempfile.TemporaryDirectory() as directory:
            source+='\ntry:HelperCreateLifetime({})\nexcept ValueError:print("refused")\n'
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],cwd=directory,capture_output=True)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(0,b'refused\n',b''))


if __name__=='__main__':unittest.main()
