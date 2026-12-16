"""Process-handle controls; natural child exit is never a product qualification."""

import inspect
import os
from pathlib import Path
import platform
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_lease_identity import lease_primitives_source
from lurker_lab.suites.linux.linux_lease_watch import LinuxLeaseWatch,linux_pidfd_witness
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity


@unittest.skipUnless(platform.system()=='Linux','Linux pidfds are required')
class LinuxLeaseWatchControls(unittest.TestCase):
    def test_actual_process_handle_stays_live_until_normal_eof_and_kernel_terminal_event(self):
        process=subprocess.Popen([sys.executable,'-I','-S','-B','-c','import sys;sys.stdin.buffer.read()'],
                                 stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        original=linux_process_identity(process.pid)
        # Only the root-UID admission is simulated; the pidfd and exit are real.
        original['uids']=[0]*4
        watch=LinuxLeaseWatch(original)
        try:
            self.assertEqual(watch.active()[0]['pid'],process.pid);self.assertFalse(watch.active()[0]['witness_bound'])
            request=watch.request()
            expected={'schema':1,'authority':'kernel-pidfd','watcher':request['process'],'fd':request['fd'],
                      'pid':process.pid,'boot':original['boot'],'original_start_ticks':original['start_ticks']}
            with self.assertRaises(ValueError):watch.bind(expected|{'original_start_ticks':original['start_ticks']+1})
            watch.bind(expected);self.assertTrue(watch.active()[0]['witness_bound'])
            process.stdin.close();self.assertEqual(process.wait(timeout=10),0)
            watch.wait();self.assertEqual(watch.active(),[]);self.assertIsNone(watch.fd)
            with self.assertRaises(ValueError):watch.request()
        finally:
            if not process.stdin.closed:process.stdin.close()
            process.wait();watch.wait()

    def test_foreign_descriptor_wrong_helper_birth_and_duplicate_metadata_cannot_supply_witness(self):
        watcher={'pid':73,'uids':[1000]*4,'boot':'boot','namespaces':{},'start_ticks':7,'state':'S'}
        helper=watcher|{'pid':74,'uids':[0]*4,'start_ticks':8}
        def identity(pid):return watcher if pid==73 else helper
        read=unittest.mock.Mock(return_value=b'Pid:\t74\nNSpid:\t74\n')
        with patch('os.geteuid',return_value=0),patch('lurker_lab.suites.linux.linux_lease_watch.linux_process_identity',side_effect=identity), \
             patch('os.readlink',return_value='anon_inode:[pidfd]'),patch('os.open',return_value=8),patch('os.close'),patch('os.read',read):
            self.assertEqual(linux_pidfd_witness(watcher,9,helper)['original_start_ticks'],8)
            with self.assertRaises(ValueError):linux_pidfd_witness(watcher,9,helper|{'start_ticks':9})
            for raw in (b'Pid:\t75\nNSpid:\t75\n',b'Pid:\t-1\nNSpid:\t-1\n',b'Pid:\t74\nPid:\t74\nNSpid:\t74\n'):
                read.return_value=raw
                with self.assertRaises(ValueError):linux_pidfd_witness(watcher,9,helper)
            with patch('os.readlink',return_value='socket:[74]'):
                with self.assertRaises(ValueError):linux_pidfd_witness(watcher,9,helper)


class FrozenPidfdWitnessControls(unittest.TestCase):
    def test_administrator_witness_is_read_only_frozen_standard_library_source(self):
        source=lease_primitives_source()+'\n'+inspect.getsource(linux_pidfd_witness)
        compile(source,'<native-pidfd-witness>','exec')
        for forbidden in ('import lurker_lab','from lurker_lab','pidfd_send_signal','os.kill','os.pidfd_open'):
            self.assertNotIn(forbidden,source)
        self.assertLess(len(source.encode()),128*1024)
