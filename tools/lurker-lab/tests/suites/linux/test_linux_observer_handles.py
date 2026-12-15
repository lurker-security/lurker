"""Root observer self-handle controls; no installed product or kernel mutation."""

import inspect
import os
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_lease_identity import lease_primitives_source
from lurker_lab.suites.linux.linux_observer_handles import linux_root_observer_witness


class RootObserverHandleControls(unittest.TestCase):
    def setUp(self):
        self.observer={'schema':1,'system':'Linux','birth_authority':'proc-start-ticks','boot':'original','pid':os.getpid(),
                       'state':'R','ppid':70,'process_group':71,'session':71,'start_ticks':700,'uids':[0]*4,'gids':[0]*4,
                       'namespaces':{name:name+':[1]' for name in ('mnt','pid','net','user')}}
        self.original=self.observer|{'pid':74,'ppid':73,'start_ticks':701}
        self.enterContext(patch('os.getuid',return_value=0));self.enterContext(patch('os.geteuid',return_value=0))
        self.identity=self.enterContext(patch('lurker_lab.suites.linux.linux_observer_handles.linux_process_identity',
                                            side_effect=lambda pid:self.observer if pid==os.getpid() else self.original))
        self.link=self.enterContext(patch('os.readlink',return_value='anon_inode:[pidfd]'))
        self.opened=self.enterContext(patch('os.open',return_value=9));self.enterContext(patch('os.close'))
        self.read=self.enterContext(patch('os.read',return_value=b'Pid:\t74\nNSpid:\t74\n'))

    def test_observer_witnesses_only_its_own_pidfd_with_an_explicit_live_target_role(self):
        value=linux_root_observer_witness(8,self.original,0)
        self.assertEqual(value,{'schema':1,'authority':'kernel-pidfd','observer':self.observer,'fd':8,'pid':74,
                                'boot':'original','original_start_ticks':701,'expected_uid':0})
        self.assertEqual(self.read.call_count,2)
        self.assertTrue(all(call.args[0]=='/proc/self/fdinfo/8' for call in self.opened.call_args_list))
        self.original=self.original|{'uids':[1000]*4}
        self.assertEqual(linux_root_observer_witness(8,self.original,1000)['expected_uid'],1000)

    def test_foreign_or_terminal_target_and_non_pidfd_descriptor_refuse(self):
        for raw in (b'Pid:\t75\nNSpid:\t75\n',b'Pid:\t-1\nNSpid:\t-1\n',b'Pid:\t74\nNSpid:\t74 1\n',
                    b'Pid:\t74\nPid:\t74\nNSpid:\t74\n',b'x'*16385):
            self.read.return_value=raw
            with self.assertRaises(ValueError):linux_root_observer_witness(8,self.original,0)
        self.link.return_value='/an/unrelated/file'
        with self.assertRaises(ValueError):linux_root_observer_witness(8,self.original,0)

    def test_nonroot_observer_wrong_roles_or_boolean_identity_fields_refuse_before_fd_reading(self):
        for descriptor,original,uid in ((True,self.original,0),(8,self.original,True),(8,self.original,1000),
                                        (8,self.observer,0),(8,self.original|{'uids':[False]*4},0),
                                        (8,self.original|{'start_ticks':True},0),(8,self.original|{'extra':True},0)):
            with self.assertRaises(ValueError):linux_root_observer_witness(descriptor,original,uid)
        with patch('os.geteuid',return_value=1000):
            with self.assertRaises(ValueError):linux_root_observer_witness(8,self.original,0)
        self.opened.assert_not_called()

    def test_changed_birth_namespace_or_repeated_snapshot_never_produces_a_witness(self):
        original=self.identity.side_effect
        for changed in ({'start_ticks':999},{'namespaces':{}},{'state':'Z'}):
            self.identity.side_effect=lambda pid,changed=changed:original(pid) if pid==os.getpid() else self.original|changed
            with self.assertRaises(ValueError):linux_root_observer_witness(8,self.original,0)
        count=0
        def repeated(pid):
            nonlocal count
            if pid==74:count+=1
            return self.original|{'start_ticks':999} if pid==74 and count>1 else original(pid)
        self.identity.side_effect=repeated
        with self.assertRaises(ValueError):linux_root_observer_witness(8,self.original,0)


class FrozenRootObserverHandleControls(unittest.TestCase):
    def test_frozen_witness_is_stdlib_only_and_does_not_signal_or_import_sdk(self):
        source=lease_primitives_source()+'\n'+inspect.getsource(linux_root_observer_witness)
        compile(source,'<root-observer-handle-library>','exec');self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','pidfd_send_signal','ctypes.CDLL'):
            self.assertNotIn(forbidden,source)
