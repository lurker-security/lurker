"""Loop discovery refusals; installed and native boundaries are synthetic."""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_helper_source import (administrator_helper_source_lease_source,linux_source_loop_candidates,
                                                 find_helper_source_lease,observe_helper_source_lease)


class HelperSourceDiscoveryControls(unittest.TestCase):
    def setUp(self):
        self.module='lurker_lab.suites.linux.linux_helper_source.';self.owner={'uid':1000,'boot':'original'}
        self.launcher={'schema':1,'system':'Linux','birth_authority':'proc-start-ticks','pid':100001,'ppid':100000,
                       'uids':[1000]*4,'boot':'original','start_ticks':700,'state':'S','namespaces':{}}
        self.client=self.launcher|{'pid':100002,'ppid':100001,'uids':[0]*4,'start_ticks':701}
        self.helper=self.client|{'pid':100003,'ppid':100002,'start_ticks':702}
        self.processes={item['pid']:item for item in (self.launcher,self.client,self.helper)}
        self.source={'device':2049,'inode':73,'mode':0o100600,'uid':1000,'gid':1000,'links':1,'bytes':536870912}
        self.endpoint={'path':'/run/lurker-run/0/loop-'+'a'*32+'/control.sock','uid':0}
        self.executable={'path':'/usr/lib/lurker/bin/lurker-helper','sha256':'b'*64,'inode':17}
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','expected_image':self.source,
                      'launcher':self.launcher,'client':None,'helper_sha256':'b'*64,'watcher':None}
        self.regular={'kind':'regular','fd':7,'flags':os.O_RDONLY,'rdevice':0,**self.source}
        self.block={'kind':'block','fd':8,'flags':os.O_RDWR,'rdevice':os.makedev(7,73)}
        self.descriptors=[self.regular,self.block]
        self.enterContext(patch(self.module+'guard_owner',return_value=self.owner))
        self.enterContext(patch('os.geteuid',return_value=0))
        self.identity=self.enterContext(patch(self.module+'linux_process_identity',side_effect=lambda pid:self.processes[pid]))
        self.installed=self.enterContext(patch(self.module+'trusted_process_executable',return_value=self.executable))
        self.enterContext(patch(self.module+'linux_helper_run_role',return_value=True))
        self.endpoint_probe=self.enterContext(patch(self.module+'linux_helper_lease_role',side_effect=lambda pid,uid:
                                                   self.endpoint if pid==self.helper['pid'] else None))
        self.ancestry=self.enterContext(patch(self.module+'linux_original_ancestry',return_value=[self.client,self.launcher]))
        self.fds=self.enterContext(patch(self.module+'linux_process_descriptors',side_effect=lambda pid:self.descriptors))
        self.enterContext(patch('pathlib.Path.iterdir',side_effect=lambda:iter(Path('/proc')/str(pid) for pid in self.processes)))
        self.enterContext(patch('os.readlink',return_value=self.executable['path']))
        self.full=self.enterContext(patch(self.module+'observe_helper_loop_lease',side_effect=lambda request:
                              {'loop':request['loop'],'lease':{'client':self.client,'helper':self.helper,'endpoint':self.endpoint}}))

    def test_loop_number_comes_only_from_the_admitted_original_helpers_writable_block_descriptor(self):
        value=observe_helper_source_lease(self.request)
        self.assertEqual(value['loop'],'/dev/loop73')
        self.full.assert_called_once_with(self.request|{'loop':'/dev/loop73','client':self.client})
        self.fds.assert_called_once_with(self.helper['pid'])
        self.assertTrue(all(call.args[1]==0 for call in self.endpoint_probe.call_args_list))

    def test_pending_discovery_is_distinct_from_a_required_positive_observation(self):
        self.descriptors=[]
        self.assertIsNone(find_helper_source_lease(self.request))
        with self.assertRaises(ValueError):observe_helper_source_lease(self.request)
        self.full.assert_not_called()

    def test_pending_interface_does_not_hide_metadata_errors_or_ambiguous_matches(self):
        self.fds.side_effect=PermissionError('unavailable metadata')
        with self.assertRaises(PermissionError):find_helper_source_lease(self.request)
        self.fds.side_effect=lambda pid:self.descriptors
        self.descriptors.append(self.block|{'fd':9,'rdevice':os.makedev(7,74)})
        with self.assertRaises(ValueError):find_helper_source_lease(self.request)

    def test_a_caller_loop_selector_or_invalid_source_identity_cannot_reach_descriptor_observation(self):
        for changed in ({'loop':'/dev/loop7'},{'schema':True},{'expected_image':self.source|{'uid':0}},
                        {'expected_image':self.source|{'bytes':True}},{'expected_image':self.source|{'links':2}},
                        {'expected_image':self.source|{'extra':True}},{'client':self.client|{'uids':[1000]*4}}):
            with self.assertRaises(ValueError):observe_helper_source_lease(self.request|changed)
        self.fds.assert_not_called();self.full.assert_not_called()

    def test_foreign_inode_path_only_source_or_write_only_source_does_not_discover_any_loop(self):
        for changed in ({'inode':74},{'flags':os.O_RDONLY|0x200000},{'flags':os.O_WRONLY}):
            self.descriptors=[self.regular|changed,self.block]
            with self.assertRaises(ValueError):observe_helper_source_lease(self.request)
        self.full.assert_not_called()

    def test_mapper_nonwritable_or_path_only_block_descriptors_cannot_select_whole_loop_devices(self):
        for changed in ({'rdevice':os.makedev(253,73)},{'flags':os.O_RDONLY},{'flags':os.O_RDWR|0x200000}):
            self.descriptors=[self.regular,self.block|changed]
            with self.assertRaises(ValueError):observe_helper_source_lease(self.request)
        self.full.assert_not_called()

    def test_unrelated_root_workflow_or_different_selected_birth_refuses_before_descriptor_observation(self):
        self.ancestry.side_effect=ValueError('not the original caller ancestry')
        with self.assertRaises(ValueError):observe_helper_source_lease(self.request)
        self.ancestry.side_effect=None
        with self.assertRaises(ValueError):observe_helper_source_lease(self.request|{'client':self.client|{'start_ticks':999}})
        self.fds.assert_not_called()

    def test_a_block_descriptor_never_replaces_full_native_backing_and_control_peer_admission(self):
        self.full.side_effect=ValueError('native source or connected peer unavailable')
        with self.assertRaises(ValueError):observe_helper_source_lease(self.request)
        self.assertEqual(self.full.call_count,1)

    def test_replaced_caller_birth_or_changed_helper_identity_refuses(self):
        self.processes[self.launcher['pid']]=self.launcher|{'start_ticks':999}
        with self.assertRaises(ValueError):observe_helper_source_lease(self.request)
        self.installed.assert_not_called()
        self.processes[self.launcher['pid']]=self.launcher
        self.full.side_effect=lambda request:{'loop':request['loop'],'lease':{'client':self.client,
                                  'helper':self.helper|{'start_ticks':999},'endpoint':self.endpoint}}
        with self.assertRaises(ValueError):observe_helper_source_lease(self.request)

    def test_multiple_native_loop_matches_refuse_instead_of_choosing_the_first_descriptor(self):
        self.descriptors=[self.regular,self.block,self.block|{'fd':9,'rdevice':os.makedev(7,74)}]
        with self.assertRaises(ValueError):observe_helper_source_lease(self.request)
        self.assertEqual(self.full.call_count,2)

    def test_duplicate_block_descriptors_require_one_unique_loop_query(self):
        self.descriptors=[self.regular,self.block,self.block|{'fd':9}]
        self.assertEqual(observe_helper_source_lease(self.request)['loop'],'/dev/loop73');self.assertEqual(self.full.call_count,1)

    def test_metadata_failure_is_not_a_source_absence_observation(self):
        self.fds.side_effect=PermissionError('metadata unavailable')
        with self.assertRaises(PermissionError):observe_helper_source_lease(self.request)
        self.full.assert_not_called()

    def test_candidate_reader_rechecks_the_original_root_birth_after_descriptor_observation(self):
        original=self.identity.side_effect;count=0
        def identity(pid):
            nonlocal count
            if pid==self.helper['pid']:count+=1
            value=original(pid)
            return value|{'start_ticks':999} if pid==self.helper['pid'] and count>1 else value
        self.identity.side_effect=identity
        with self.assertRaises(ValueError):linux_source_loop_candidates(self.helper,self.source)

    def test_candidate_reader_cannot_accept_a_caller_role_or_unbounded_loop_inventory(self):
        with self.assertRaises(ValueError):linux_source_loop_candidates(self.launcher,self.source)
        self.fds.assert_not_called()
        self.descriptors=[self.regular]+[self.block|{'fd':unit+8,'rdevice':os.makedev(7,unit)} for unit in range(129)]
        with self.assertRaises(ValueError):linux_source_loop_candidates(self.helper,self.source)


class FrozenHelperSourceDiscoveryControls(unittest.TestCase):
    def test_bounded_frozen_observer_refuses_unknown_input_without_mutation_or_sdk_import(self):
        source=administrator_helper_source_lease_source();compile(source,'<helper-source-discovery>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','LOOP_CONFIGURE','os.kill','ctypes.CDLL'):
            self.assertNotIn(forbidden,source)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',capture_output=True)
        self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'native helper source-lease discovery refused'))
        self.assertEqual(result.stderr,b'')
