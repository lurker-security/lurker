"""Loop discovery refusals; installed and native boundaries are synthetic."""

import os
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_cli_source import linux_source_loop_candidates


class SourceLoopCandidates(unittest.TestCase):
    def setUp(self):
        self.module = 'lurker_lab.suites.linux.linux_cli_source.'
        self.launcher={'schema':1,'system':'Linux','birth_authority':'proc-start-ticks','pid':100001,'ppid':100000,
                       'uids':[1000]*4,'boot':'original','start_ticks':700,'state':'S','namespaces':{}}
        self.client=self.launcher|{'pid':100002,'ppid':100001,'uids':[0]*4,'start_ticks':701}
        self.helper=self.client|{'pid':100003,'ppid':100002,'start_ticks':702}
        self.processes={item['pid']:item for item in (self.launcher,self.client,self.helper)}
        self.source={'device':2049,'inode':73,'mode':0o100600,'uid':1000,'gid':1000,'links':1,'bytes':536870912}
        self.regular={'kind':'regular','fd':7,'flags':os.O_RDONLY,'rdevice':0,**self.source}
        self.block={'kind':'block','fd':8,'flags':os.O_RDWR,'rdevice':os.makedev(7,73)}
        self.descriptors=[self.regular,self.block]
        self.enterContext(patch('os.geteuid',return_value=0))
        self.identity=self.enterContext(patch(self.module+'linux_process_identity',side_effect=lambda pid:self.processes[pid]))
        self.fds=self.enterContext(patch(self.module+'linux_process_descriptors',side_effect=lambda pid:self.descriptors))
    def test_foreign_inode_path_only_source_or_write_only_source_does_not_discover_any_loop(self):
        for changed in ({'inode':74},{'flags':os.O_RDONLY|0x200000},{'flags':os.O_WRONLY}):
            self.descriptors=[self.regular|changed,self.block]
            self.assertEqual(linux_source_loop_candidates(self.helper, self.source), [])

    def test_mapper_nonwritable_or_path_only_block_descriptors_cannot_select_whole_loop_devices(self):
        for changed in ({'rdevice':os.makedev(253,73)},{'flags':os.O_RDONLY},{'flags':os.O_RDWR|0x200000}):
            self.descriptors=[self.regular,self.block|changed]
            self.assertEqual(linux_source_loop_candidates(self.helper, self.source), [])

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
