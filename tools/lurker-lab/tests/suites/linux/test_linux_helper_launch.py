"""Installed helper input gate controls, without executing an installed application."""

import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_helper_launch import administrator_helper_launch_source,observe_helper_launch


class OriginalHelperLaunchControls(unittest.TestCase):
    def setUp(self):
        self.module='lurker_lab.suites.linux.linux_helper_launch.';self.owner={'uid':1000,'boot':'original'}
        self.guardian={'pid':73,'ppid':70,'uids':[1000]*4,'boot':'original','start_ticks':700,'state':'S','namespaces':{}}
        self.child=self.guardian|{'pid':74,'ppid':73,'start_ticks':701}
        self.request={'schema':1,'lock':self.owner,'guardian':self.guardian,'child':self.child,'helper_sha256':'a'*64}
        self.executable={'path':'/usr/lib/lurker/bin/lurker-helper','inode':17,'sha256':'a'*64}
        self.enterContext(patch(self.module+'guard_owner',return_value=self.owner))
        self.identity=self.enterContext(patch(self.module+'linux_process_identity',side_effect=lambda pid:
                                                self.child if pid==74 else self.guardian))
        self.installed=self.enterContext(patch(self.module+'trusted_process_executable',return_value=self.executable))
        self.role=self.enterContext(patch(self.module+'linux_helper_run_role',return_value=True))
        self.path=self.enterContext(patch('os.readlink',return_value=self.executable['path']))

    def test_original_child_package_and_run_role_are_admitted_before_private_input(self):
        value=observe_helper_launch(self.request)
        self.assertEqual(value,{'schema':1,'system':'Linux','scope':'installed-helper-input-admission','boot':'original',
                                'guardian':self.guardian,'child':self.child,'executable':self.executable,
                                'input_policy':'private-memory-pipe'})
        self.installed.assert_called_once_with(74,self.executable['path'],'a'*64)
        self.role.assert_called_once_with(74,False)

    def test_original_birth_is_repeated_during_the_exec_transition(self):
        self.path.side_effect=['/protected/python',self.executable['path']]
        with patch('time.sleep') as slept:
            observe_helper_launch(self.request)
            slept.assert_called_once_with(0.005)
        self.assertGreaterEqual(self.identity.call_count,7)

    def test_wrong_executable_wait_does_not_admit_a_terminal_or_replaced_original_child(self):
        self.path.return_value='/protected/python'
        with patch('time.monotonic',side_effect=[0,3]):
            with self.assertRaises(ValueError):observe_helper_launch(self.request)
        self.installed.assert_not_called()
        for change in ({'state':'Z'},{'start_ticks':999},{'uids':[0]*4},{'namespaces':{'mnt':'foreign'}}):
            self.identity.side_effect=lambda pid,change=change:self.child|change if pid==74 else self.guardian
            with self.assertRaises(ValueError):observe_helper_launch(self.request)
        self.installed.assert_not_called()

    def test_foreign_parent_login_role_boot_or_request_cannot_reach_package_admission(self):
        for change in ({'schema':True},{'extra':True},{'helper_sha256':'bad'},
                       {'guardian':self.guardian|{'uids':[0]*4}},{'child':self.child|{'ppid':75}},
                       {'child':self.child|{'boot':'other'}},{'child':self.child|{'uids':[0]*4}}):
            with self.assertRaises(ValueError):observe_helper_launch(self.request|change)
        self.installed.assert_not_called();self.role.assert_not_called()

    def test_wrong_installed_bytes_or_run_arguments_never_produce_input_authority(self):
        self.installed.side_effect=ValueError('different installed bytes')
        with self.assertRaises(ValueError):observe_helper_launch(self.request)
        self.role.assert_not_called()
        self.installed.side_effect=None;self.role.return_value=False
        with self.assertRaises(ValueError):observe_helper_launch(self.request)

    def test_unavailable_process_metadata_is_not_treated_as_a_completed_exec(self):
        self.identity.side_effect=PermissionError('metadata unavailable')
        with self.assertRaises(PermissionError):observe_helper_launch(self.request)
        self.installed.assert_not_called()


class FrozenHelperLaunchControls(unittest.TestCase):
    def test_frozen_administrator_gate_never_reads_private_request_input_or_imports_sdk(self):
        source=administrator_helper_launch_source();compile(source,'<helper-input-admission>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','os.fork','ctypes.CDLL'):
            self.assertNotIn(forbidden,source)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',capture_output=True)
        self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'native helper input admission refused'))
        self.assertEqual(result.stderr,b'')
