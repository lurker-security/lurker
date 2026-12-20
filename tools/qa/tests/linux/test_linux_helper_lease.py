"""S04 role and lease refusal controls; installed-product qualification is separate."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_helper_lease import (administrator_helper_lease_source,linux_helper_run_role,
                                                observe_helper_loop_lease)


class HelperRunRoleControls(unittest.TestCase):
    def test_only_the_two_fixed_installed_run_roles_are_accepted(self):
        with tempfile.TemporaryFile() as stream,patch('os.geteuid',return_value=0):
            for privileged,raw in ((False,b'/usr/lib/lurker/bin/lurker-helper\0run\0'),
                                   (True,b'/usr/lib/lurker/bin/lurker-helper\0--as-root\0run\0')):
                stream.seek(0);stream.truncate();stream.write(raw);stream.flush();stream.seek(0)
                with patch('os.open',side_effect=lambda *args:os.dup(stream.fileno())):
                    self.assertTrue(linux_helper_run_role(73,privileged))
                    stream.seek(0);self.assertFalse(linux_helper_run_role(73,not privileged))
            for raw in (b'/other/helper\0run\0',b'/usr/lib/lurker/bin/lurker-helper\0run',
                        b'/usr/lib/lurker/bin/lurker-helper\0run\0secret\0',b'x'*16385):
                stream.seek(0);stream.truncate();stream.write(raw);stream.flush();stream.seek(0)
                with patch('os.open',side_effect=lambda *args:os.dup(stream.fileno())):
                    if len(raw)>16384:
                        with self.assertRaises(ValueError):linux_helper_run_role(73,False)
                    else:self.assertFalse(linux_helper_run_role(73,False))

    def test_role_selectors_and_nonadministrator_refuse_before_reading_any_arguments(self):
        with patch('os.open') as opened,patch('os.geteuid',return_value=0):
            for pid,role in ((True,False),(-1,False),(73,1),(73,None)):
                with self.assertRaises(ValueError):linux_helper_run_role(pid,role)
            with patch('os.geteuid',return_value=1000):
                with self.assertRaises(ValueError):linux_helper_run_role(73,False)
            opened.assert_not_called()


class PrivateHelperLeaseControls(unittest.TestCase):
    def setUp(self):
        self.module='lurker_lab.suites.linux.linux_helper_lease.'
        self.owner={'uid':1000,'boot':'original'}
        self.launcher={'pid':100001,'ppid':100000,'uids':[1000]*4,'boot':'original','start_ticks':700,'state':'S'}
        self.client=self.launcher|{'pid':100002,'ppid':100001,'uids':[0]*4,'start_ticks':701}
        self.helper=self.client|{'pid':100003,'ppid':100002,'start_ticks':702}
        self.processes={item['pid']:item for item in (self.launcher,self.client,self.helper)}
        self.loop={'loop':'/dev/loop7','source':{'inode':73}}
        self.endpoint={'path':'/run/lurker-run/0/loop-'+'0'*32+'/control.sock','uid':0}
        self.executable={'path':'/usr/lib/lurker/bin/lurker-helper','sha256':'a'*64,'inode':17}
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','expected_image':{'inode':73},
                      'loop':'/dev/loop7','launcher':self.launcher,'client':None,'helper_sha256':'a'*64,'watcher':None}
        self.enterContext(patch(self.module+'guard_owner',return_value=self.owner))
        self.loop_probe=self.enterContext(patch(self.module+'observe_linux_loop',return_value=self.loop))
        self.installed=self.enterContext(patch(self.module+'trusted_process_executable',return_value=self.executable))
        self.enterContext(patch('pathlib.Path.iterdir',side_effect=lambda:iter(Path('/proc')/str(pid) for pid in self.processes)))
        self.enterContext(patch('os.readlink',return_value=self.executable['path']))
        self.enterContext(patch(self.module+'linux_process_identity',side_effect=lambda pid:self.processes[pid]))
        self.run_role=self.enterContext(patch(self.module+'linux_helper_run_role',
                            side_effect=lambda pid,root:pid==(self.client['pid'] if root else self.launcher['pid'])))
        self.endpoint_probe=self.enterContext(patch(self.module+'linux_helper_lease_role',return_value=self.endpoint))
        self.ancestry=self.enterContext(patch(self.module+'linux_original_ancestry',return_value=[self.client,self.launcher]))
        self.proof={'source':self.request['expected_image'],'loop':self.loop,'client':self.client,'helper':self.helper,
                    'source_fds':[7],'loop_fds':[8],'control':{'original_peer':73}}
        self.join=self.enterContext(patch(self.module+'linux_lease_source_peer',return_value=self.proof))

    def test_root_workflow_and_direct_lease_child_use_the_root_endpoint_and_same_installed_inode(self):
        value=observe_helper_loop_lease(self.request)['lease']
        self.assertEqual((value['client'],value['helper'],value['launcher']),(self.client,self.helper,self.launcher))
        self.assertEqual((value['endpoint'],value['executable'],value['watcher']),(self.endpoint,self.executable,None))
        self.assertEqual(self.join.call_count,2)
        self.assertTrue(all(call.args[1]==0 for call in self.endpoint_probe.call_args_list))
        self.ancestry.assert_called_with(self.client,self.launcher,1000)

    def test_repeat_observation_accepts_only_the_original_selected_root_workflow(self):
        self.assertEqual(observe_helper_loop_lease(self.request|{'client':self.client})['lease']['client'],self.client)
        with self.assertRaises(ValueError):observe_helper_loop_lease(self.request|{'client':self.client|{'start_ticks':999}})

    def test_fixed_request_or_wrong_roles_refuse_before_package_or_native_reads(self):
        for changed in ({'schema':True},{'extra':True},{'helper_sha256':'bad'},
                        {'launcher':self.launcher|{'uids':[0]*4}},{'client':self.client|{'uids':[1000]*4}},
                        {'client':self.client|{'boot':'foreign'}}):
            with self.assertRaises(ValueError):observe_helper_loop_lease(self.request|changed)
        self.installed.assert_not_called();self.loop_probe.assert_not_called()

    def test_source_or_peer_refusal_cannot_be_replaced_by_an_installed_filename(self):
        self.join.side_effect=ValueError('different source or peer')
        with self.assertRaises(ValueError):observe_helper_loop_lease(self.request)

    def test_unrelated_root_workflow_or_reparented_lease_cannot_supply_ownership(self):
        self.ancestry.side_effect=ValueError('outside original ancestry')
        with self.assertRaises(ValueError):observe_helper_loop_lease(self.request)
        self.ancestry.side_effect=None
        self.processes[self.helper['pid']]=self.helper|{'ppid':1}
        with self.assertRaises(ValueError):observe_helper_loop_lease(self.request)
        self.join.assert_not_called()

    def test_wrong_installed_inode_or_launch_role_refuse_before_any_lease_join(self):
        self.installed.side_effect=[self.executable,self.executable|{'inode':18}]
        with self.assertRaises(ValueError):observe_helper_loop_lease(self.request)
        self.installed.side_effect=None;self.run_role.side_effect=lambda pid,root:False
        with self.assertRaises(ValueError):observe_helper_loop_lease(self.request)
        self.join.assert_not_called()

    def test_same_guardian_must_witness_two_distinct_original_root_process_handles(self):
        watcher={'process':{'pid':100000,'uids':[1000]*4},'client_fd':9,'helper_fd':10}
        with patch(self.module+'linux_pidfd_witness',side_effect=lambda guardian,fd,original:{'fd':fd,'pid':original['pid']}) as witness:
            proof=observe_helper_loop_lease(self.request|{'watcher':watcher})['lease']
            self.assertEqual(proof['watcher'],{'client':{'fd':9,'pid':100002},'helper':{'fd':10,'pid':100003}})
            self.assertEqual(witness.call_count,2)
            for changed in ({'helper_fd':9},{'process':watcher['process']|{'pid':100004}},
                            {'process':watcher['process']|{'uids':[0]*4}},{'unknown':True}):
                with self.assertRaises(ValueError):observe_helper_loop_lease(self.request|{'watcher':watcher|changed})
            self.assertEqual(witness.call_count,2)

    def test_changed_endpoint_ancestry_or_connected_peer_refuse_on_repeat(self):
        for target,values in ((self.endpoint_probe,[self.endpoint,self.endpoint|{'uid':1000}]),
                              (self.ancestry,[[self.client,self.launcher],[self.client|{'ppid':99},self.launcher]]),
                              (self.join,[self.proof,self.proof|{'control':{'different_peer':74}}])):
            with self.subTest(target=target):
                target.side_effect=values
                with self.assertRaises(ValueError):observe_helper_loop_lease(self.request)
                target.side_effect=None

    def test_ambiguous_installed_lease_children_refuse_instead_of_selecting_the_first(self):
        other=self.helper|{'pid':100004,'start_ticks':703};self.processes[other['pid']]=other
        with self.assertRaises(ValueError):observe_helper_loop_lease(self.request)


class FrozenPrivateHelperLeaseControls(unittest.TestCase):
    def test_frozen_program_refuses_unknown_input_and_never_imports_sdk_or_mutates_resources(self):
        program=administrator_helper_lease_source();compile(program,'<native-private-helper-lease>','exec')
        self.assertLess(len(program.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','LOOP_CONFIGURE','os.kill','ctypes.CDLL'):
            self.assertNotIn(forbidden,program)
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',program],input=b'{}',cwd=directory,capture_output=True)
            self.assertEqual(result.returncode,1)
            self.assertEqual(json.loads(result.stdout),{'schema':1,'state':'refused','error_type':'ValueError',
                                                       'error':'native private-helper lease admission refused'})
            self.assertEqual(result.stderr,b'');self.assertEqual(list(Path(directory).iterdir()),[])
