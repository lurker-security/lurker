"""Assigned Linux process identity, distinct session and natural zombie/reap controls."""

import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import unittest
import tempfile

from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.linux.linux_process_identity import linux_original_process_absence,linux_process_identity
from lurker_lab.suites.linux.linux_process_fds import linux_process_descriptors


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned Linux VM is required')
class NativeLinuxProcessIdentityControls(unittest.TestCase):
    def test_kernel_birth_credentials_session_and_zombie_are_distinct_from_original_absence(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid,identity.system),(os.getuid(),'Linux'))
        parent=linux_process_identity(os.getpid())
        self.assertEqual((parent['ppid'],parent['process_group'],parent['session']),(os.getppid(),os.getpgrp(),os.getsid(0)))
        self.assertEqual((parent['uids'],parent['gids']),([os.getuid()]*4,[os.getgid()]*4))
        with tempfile.TemporaryFile() as held:
            held.write(b'private descriptor bytes');held.flush()
            before=held.tell();info=os.fstat(held.fileno())
            selected=[value for value in linux_process_descriptors(os.getpid()) if value['fd']==held.fileno()]
            self.assertEqual(len(selected),1);self.assertEqual((selected[0]['device'],selected[0]['inode']),(info.st_dev,info.st_ino))
            self.assertEqual(selected[0]['kind'],'regular');self.assertEqual(selected[0]['flags']&os.O_ACCMODE,os.O_RDWR)
            self.assertEqual(held.tell(),before)  # The observer did not duplicate or read the target file.
        child=subprocess.Popen([sys.executable,'-I','-S','-B','-c',"import sys;print('ready',flush=True);sys.stdin.buffer.read()"],
                               stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        try:
            self.assertEqual(child.stdout.readline(),b'ready\n');original=linux_process_identity(child.pid)
            self.assertEqual((original['ppid'],original['process_group'],original['session']),(os.getpid(),child.pid,child.pid))
            self.assertEqual(original['namespaces'],parent['namespaces']);self.assertEqual(original['boot'],parent['boot'])
            self.assertFalse(linux_original_process_absence(original)['original_absent'])
            child.stdin.close();observed=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOWAIT)
            self.assertEqual((observed.si_pid,observed.si_status),(child.pid,0))
            self.assertFalse(linux_original_process_absence(original)['original_absent'])
            self.assertEqual(child.wait(timeout=30),0)
            self.assertTrue(linux_original_process_absence(original)['original_absent'])
            self.assertEqual(child.stderr.read(),b'')
        finally:
            if not child.stdin.closed:child.stdin.close()
            child.wait();child.stdout.close();child.stderr.close()
