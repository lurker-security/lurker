"""Scripted observer controls; these do not provide installed-product credit."""

import copy
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux import linux_helper_lifetime as handles
from lurker_lab.suites.linux import linux_helper_open_lifetime as lifetime


class HelperOpenLifetimeControls(unittest.TestCase):
    def setUp(self):
        self.owner={'uid':1000,'boot':'original'}
        self.guardian={'pid':72,'ppid':71,'uids':[1000]*4,'boot':'original','namespaces':{},'state':'S','start_ticks':100}
        self.launcher=self.guardian|{'pid':73,'ppid':72,'start_ticks':101}
        self.workflow=self.launcher|{'pid':74,'ppid':73,'uids':[0]*4,'start_ticks':102}
        self.helper=self.workflow|{'pid':75,'ppid':74,'start_ticks':103}
        self.observer=self.workflow|{'pid':90,'ppid':89,'start_ticks':110}
        self.processes={p['pid']:p for p in (self.guardian,self.launcher,self.workflow,self.helper,self.observer)}
        self.source={'device':2049,'inode':17,'mode':0o100600,'uid':1000,'gid':1000,'links':1,'bytes':536870912}
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','guardian':self.guardian,
                      'launcher':self.launcher,'helper_sha256':'a'*64,'source':self.source,'phase':0}
        self.value={'source':self.source,'loop':'/dev/loop7','lease':{'source':self.source,'client':self.workflow,
            'helper':self.helper,'launcher':self.launcher,'ancestry':[self.workflow,self.launcher],
            'watcher':None,'control':{'client_fd':7,'helper_fd':8},'endpoint':{'path':'original'}}}
        self.terminal=set();self.registered=set();self.present=set()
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
        self.enterContext(patch.object(lifetime,'linux_root_observer_witness',side_effect=lambda *args:self.witness(*args)))
        self.enterContext(patch.object(lifetime,'guard_owner',return_value=self.owner))
        self.fixture=self.enterContext(patch.object(lifetime,'helper_open_fixture',return_value={}))
        self.find=self.enterContext(patch.object(lifetime,'find_helper_source_lease',side_effect=lambda request:copy.deepcopy(self.value)))
        self.required=self.enterContext(patch.object(lifetime,'observe_helper_source_lease',side_effect=lambda request:copy.deepcopy(self.value)))
        self.absence=self.enterContext(patch.object(lifetime,'linux_original_process_absence',side_effect=lambda original:
            {'pid':original['pid'],'original_absent':original['pid'] not in self.present}))

    def admitted(self):
        observer=lifetime.HelperOpenLifetime(self.request);self.assertTrue(observer.advance());return observer

    def test_pending_discovery_does_not_claim_completion_or_capture_handles(self):
        observer=lifetime.HelperOpenLifetime(self.request);self.find.side_effect=None;self.find.return_value=None
        self.assertFalse(observer.advance());self.pidfd.assert_not_called();self.required.assert_not_called()
        with self.assertRaises(ValueError):observer.finish()
        self.absence.assert_not_called();self.assertIsNone(observer.retirement)

    def test_original_pair_is_bound_before_retirement_and_mount_success_is_separate(self):
        observer=self.admitted();self.assertEqual(set(observer.handles),{'workflow','lease'})
        self.assertEqual(self.required.call_args.args[0]['client'],self.workflow)
        self.assertIsNone(self.required.call_args.args[0]['watcher'])
        self.close.assert_not_called();self.terminal.update({1074,1075})
        proof=observer.finish();self.assertEqual(proof['scope'],'helper-open-original-roles-retired')
        self.assertTrue(proof['source_lease_proven']);self.assertFalse(proof['mounted_source_proven'])
        self.assertEqual({call.args[0]['pid'] for call in self.absence.call_args_list},{73,74,75})
        self.assertEqual(observer.pending(),[])

    def test_changed_peer_source_or_process_cannot_replace_the_captured_pair(self):
        changes=(lambda v:v['lease']['control'].update(helper_fd=9),
                 lambda v:v['lease']['helper'].update(start_ticks=999),
                 lambda v:v['source'].update(inode=18),
                 lambda v:v['lease']['endpoint'].update(path='replacement'))
        for change in changes:
            with self.subTest(change=change):
                changed=copy.deepcopy(self.value);change(changed)
                self.required.side_effect=None;self.required.return_value=changed
                observer=lifetime.HelperOpenLifetime(self.request)
                with self.assertRaises(ValueError):observer.advance()
                self.assertEqual({row['pid'] for row in observer.pending()},{74,75})
                self.assertIsNone(observer.proof);self.terminal.update({1074,1075});observer.wait();self.terminal.clear()

    def test_disappeared_positive_observation_is_failure_and_retains_handles(self):
        self.required.side_effect=ValueError('no live pair')
        observer=lifetime.HelperOpenLifetime(self.request)
        with self.assertRaises(ValueError):observer.advance()
        self.assertEqual(len(observer.pending()),2);self.close.assert_not_called()

    def test_process_scheduling_state_can_change_without_changing_its_birth(self):
        changed=copy.deepcopy(self.value)
        for role in ('client','helper','launcher'):changed['lease'][role]['state']='R'
        for original in changed['lease']['ancestry']:original['state']='R'
        self.required.side_effect=None;self.required.return_value=changed
        self.admitted()

    def test_failed_witness_keeps_original_handle_for_natural_drain(self):
        observer=lifetime.HelperOpenLifetime(self.request);self.witness.side_effect=ValueError('not witnessed')
        with self.assertRaises(ValueError):observer.advance()
        self.assertEqual(observer.pending()[0]['pid'],74);self.assertFalse(observer.pending()[0]['witness_bound'])
        self.close.assert_not_called();self.terminal.add(1074);observer.wait();self.assertEqual(observer.pending(),[])

    def test_live_roles_or_unreaped_caller_refuse_and_cannot_be_retried(self):
        observer=self.admitted()
        with self.assertRaises(ValueError):observer.finish()
        self.absence.assert_not_called();self.terminal.update({1074,1075});observer.wait();self.terminal.clear()
        observer=self.admitted();self.terminal.update({1074,1075});self.present.add(73)
        with self.assertRaises(ValueError):observer.finish()
        self.assertIsNone(observer.retirement);self.present.clear()
        with self.assertRaises(ValueError):observer.finish()

    def test_zombie_presence_remains_in_first_failure_after_eventual_drain(self):
        observer=self.admitted();self.terminal.update({1074,1075});self.present.add(75)
        with self.assertRaises(ValueError):observer.finish()
        self.assertFalse(observer.retirement['processes']['lease']['original_absent'])
        self.present.clear();observer.wait()
        with self.assertRaises(ValueError):observer.finish()
        self.assertFalse(observer.retirement['processes']['lease']['original_absent'])

    def test_unknown_request_fields_and_reused_caller_refuse_before_capture(self):
        for changed in ({'command':'arbitrary'},{'schema':True},{'launcher':self.launcher|{'ppid':71}}):
            with self.assertRaises(ValueError):lifetime.HelperOpenLifetime(self.request|changed)
        observer=lifetime.HelperOpenLifetime(self.request);self.processes[73]=self.launcher|{'start_ticks':999}
        with self.assertRaises(ValueError):observer.advance()
        self.pidfd.assert_not_called()


class HelperOpenFixtureControls(unittest.TestCase):
    def setUp(self):
        directory=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(lifetime,'STORAGE_FIXTURE_BASE',str(directory)))
        self.enterContext(patch.object(lifetime,'root_path',side_effect=lambda path,*args:path))
        self.prefix=directory/('a'*32);self.prefix.mkdir();(self.prefix/'source').mkdir();(self.prefix/'journal').mkdir()
        self.image=str(self.prefix/'source/image');Path(self.image).touch(mode=0o600)
        with open(self.image,'r+b') as output:output.truncate(536870912)
        self.source=lifetime.storage_source_record(os.lstat(self.image));self.owner={'uid':os.getuid(),'boot':'original'}
        self.claim={'schema':1,'scope':'installed-storage-fixture','lock':self.owner,'transaction':'a'*32,
            'image':self.image,'source':self.source,'gid':os.getgid(),'source_parent':str(self.prefix/'source'),
            'mountpoint':str(self.prefix/'mnt'),'profile':{'observed':'profile'},
            'source_parent_identity':lifetime.mount_root_metadata(os.lstat(self.prefix/'source'))}
        self.state={'schema':1,'status':'closed','next_phase':0,'current_chain':None}
        self.save()

    def save(self):
        for name,value in (('claim',self.claim),('state',self.state)):
            (self.prefix/'journal'/(name+'.json')).write_text(json.dumps(value))

    def test_original_closed_fixture_is_admitted_for_each_exact_phase(self):
        for phase in range(3):
            self.state['next_phase']=phase;self.save()
            self.assertEqual(lifetime.helper_open_fixture(self.image,self.source,phase,self.owner),self.claim)

    def test_phase_order_open_state_or_unknown_image_is_refused(self):
        for phase in (True,-1,3,1):
            with self.assertRaises(ValueError):lifetime.helper_open_fixture(self.image,self.source,phase,self.owner)
        with self.assertRaises(ValueError):lifetime.helper_open_fixture(self.image+'/../image',self.source,0,self.owner)
        self.state['status']='open';self.save()
        with self.assertRaises(ValueError):lifetime.helper_open_fixture(self.image,self.source,0,self.owner)

    def test_replaced_image_or_link_cannot_use_the_original_journal(self):
        Path(self.image).rename(self.image+'.original');Path(self.image).symlink_to(self.image+'.original')
        with self.assertRaises(OSError):lifetime.helper_open_fixture(self.image,self.source,0,self.owner)
        Path(self.image).unlink();Path(self.image).touch(mode=0o600)
        with open(self.image,'r+b') as output:output.truncate(536870912)
        with self.assertRaises(ValueError):lifetime.helper_open_fixture(self.image,self.source,0,self.owner)

    def test_changed_journal_owner_source_or_parent_cannot_admit_a_fixture(self):
        for field,value in (('lock',self.owner|{'boot':'foreign'}),('source',self.source|{'inode':0}),
                            ('profile',{}),('source_parent_identity',{})):
            with self.subTest(field=field):
                original=self.claim[field];self.claim[field]=value;self.save()
                with self.assertRaises(ValueError):lifetime.helper_open_fixture(self.image,self.source,0,self.owner)
                self.claim[field]=original

    def test_frozen_program_is_self_contained_and_read_only(self):
        source=lifetime.helper_open_lifetime_primitives_source();namespace={};exec(source,namespace)
        for name in ('HelperOpenLifetime','helper_open_fixture','linux_root_observer_witness','linux_original_process_absence'):
            self.assertTrue(callable(namespace[name]))
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','os.kill','os.fork','LOOP_CONFIGURE'):
            self.assertNotIn(forbidden,source)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source+'\ntry:HelperOpenLifetime({})\nexcept ValueError:print("refused")\n'],
                              cwd=self.prefix,capture_output=True)
        self.assertEqual((result.returncode,result.stdout,result.stderr),(0,b'refused\n',b''))


if __name__=='__main__':unittest.main()
