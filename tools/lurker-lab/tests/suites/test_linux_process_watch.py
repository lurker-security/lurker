"""Explicit process-handle credential roles; no installed-product qualification."""

import inspect
import os
import platform
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_lease_identity import lease_primitives_source
from lurker_lab.suites.linux.linux_lease_watch import LinuxLeaseWatch
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.suites.linux.linux_process_watch import LinuxProcessWatch,linux_process_pidfd_witness


@unittest.skipUnless(platform.system()=='Linux','Linux process handles are required')
class ExplicitProcessWatchControls(unittest.TestCase):
    def test_real_caller_process_is_held_until_natural_eof_and_kernel_termination(self):
        process=subprocess.Popen([sys.executable,'-I','-S','-B','-c','import sys;sys.stdin.buffer.read()'],
                                 stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        original=linux_process_identity(process.pid);watch=LinuxProcessWatch(original,os.getuid())
        try:
            self.assertEqual(watch.active()[0]['pid'],process.pid)
            with self.assertRaises(ValueError):LinuxProcessWatch(original,os.getuid()+1)
            if os.getuid()!=0:
                with self.assertRaises(ValueError):LinuxLeaseWatch(original)
            process.stdin.close();self.assertEqual(process.wait(timeout=10),0)
            watch.wait();self.assertEqual(watch.active(),[])
        finally:
            if not process.stdin.closed:process.stdin.close()
            process.wait();watch.wait()

    def test_native_witness_admits_only_the_declared_caller_or_administrator_role(self):
        watcher={'pid':73,'uids':[1000]*4,'boot':'original','namespaces':{},'state':'S','start_ticks':700}
        target=watcher|{'pid':74,'start_ticks':701}
        def identity(pid):return watcher if pid==73 else target
        with patch('os.geteuid',return_value=0),patch('lurker_lab.suites.linux.linux_process_watch.linux_process_identity',side_effect=identity), \
             patch('os.readlink',return_value='anon_inode:[pidfd]'),patch('os.open',return_value=8),patch('os.close'), \
             patch('os.read',return_value=b'Pid:\t74\nNSpid:\t74\n'):
            self.assertEqual(linux_process_pidfd_witness(watcher,9,target,1000)['pid'],74)
            with self.assertRaises(ValueError):linux_process_pidfd_witness(watcher,9,target,0)
            target['uids']=[0]*4
            self.assertEqual(linux_process_pidfd_witness(watcher,9,target,0)['pid'],74)
            for role in (1000,1001,True):
                with self.assertRaises(ValueError):linux_process_pidfd_witness(watcher,9,target,role)
            with self.assertRaises(ValueError):linux_process_pidfd_witness(watcher,9,target|{'state':'Z'},0)
            with self.assertRaises(ValueError):linux_process_pidfd_witness(watcher,9,target|{'start_ticks':702},0)
            with patch('os.read',return_value=b'Pid:\t-1\nNSpid:\t-1\n'):
                with self.assertRaises(ValueError):linux_process_pidfd_witness(watcher,9,target,0)


class FrozenProcessWitnessControls(unittest.TestCase):
    def test_read_only_witness_is_frozen_stdlib_without_signals_or_handle_creation(self):
        source=lease_primitives_source()+'\n'+inspect.getsource(linux_process_pidfd_witness)
        compile(source,'<process-witness>','exec');self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','pidfd_send_signal','os.kill','os.pidfd_open'):
            self.assertNotIn(forbidden,source)
