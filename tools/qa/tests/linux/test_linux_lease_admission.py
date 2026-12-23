"""Synthetic installed-executable and helper-selection controls, without product qualification."""

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_lease_admission import (administrator_cli_lease_source,linux_helper_lease_role,observe_cli_loop_lease,
                                                    trusted_process_executable)


class LeaseEndpointControls(unittest.TestCase):
    def observe(self, root, *, uid=1000, owner=1000):
        endpoint = root + '/loop-' + 'b'*32 + '/control.sock'
        packet = b'/usr/lib/lurker/bin/lurker-helper\0loop-lease\0' + endpoint.encode() + b'\0'
        private = SimpleNamespace(st_mode=0o40700, st_uid=owner, st_dev=7, st_ino=12)
        sock = SimpleNamespace(st_mode=0o140600, st_uid=uid, st_nlink=1, st_dev=7, st_ino=13)
        with (patch('os.open', return_value=7), patch('os.read', return_value=packet), patch('os.close'),
              patch('pwd.getpwuid', return_value=SimpleNamespace(pw_dir='/home/a.b')),
              patch.object(Path, 'resolve', return_value=Path('/home/a.b')), patch.object(Path, 'lstat', return_value=private),
              patch('lurker_lab.suites.linux.linux_lease_admission.open_mount_directory', return_value=8),
              patch('os.fstat', return_value=private), patch('os.stat', return_value=sock)):
            return linux_helper_lease_role(19, uid)

    def test_only_the_private_root_selected_by_the_installed_cli_is_accepted(self):
        expected = '/home/a.b/.lurker/run'
        self.assertEqual(self.observe(expected)['uid'], 1000)
        self.assertEqual(self.observe('/run/lurker-run/0', uid=0, owner=0)['uid'], 0)
        for other in ('/tmp/lurker/1000/lurker-run', '/run/lurker-run/1000', '/home/axb/.lurker/run'):
            self.assertIsNone(self.observe(other))
        with self.assertRaisesRegex(ValueError, 'not private'):
            self.observe(expected, owner=1001)


class TrustedLeaseExecutableControls(unittest.TestCase):
    def test_actual_bytes_inode_and_original_process_are_bound_to_the_admitted_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            executable=Path(temporary)/'inert-executable';executable.write_bytes(b'inert-public-executable');executable.chmod(0o755)
            digest=hashlib.sha256(executable.read_bytes()).hexdigest();real_stat=os.stat
            def stat(path,*args,**kwargs):return real_stat(executable) if str(path)=='/proc/73/exe' else real_stat(path,*args,**kwargs)
            with patch('os.geteuid',return_value=0),patch('lurker_lab.suites.linux.linux_lease_admission.root_path',side_effect=lambda path:Path(path)), \
                 patch('lurker_lab.suites.linux.linux_lease_admission.linux_process_identity',return_value={'pid':73,'start_ticks':700,'state':'S'}), \
                 patch('os.stat',side_effect=stat),patch('os.readlink',return_value=str(executable)):
                result=trusted_process_executable(73,str(executable),digest)
                self.assertEqual((result['sha256'],result['inode']),(digest,real_stat(executable).st_ino))
                with self.assertRaises(ValueError):trusted_process_executable(73,str(executable),'0'*64)
                with patch('os.readlink',return_value=str(executable)+'-replaced'):
                    with self.assertRaises(ValueError):trusted_process_executable(73,str(executable),digest)


class CliLeaseSelectionControls(unittest.TestCase):
    def setUp(self):
        self.owner={'uid':1000,'boot':'original'};self.client={'pid':100001,'ppid':100000,'uids':[1000]*4,'boot':'original'}
        self.helper={'pid':100002,'uids':[0]*4,'boot':'original'};self.loop={'loop':'/dev/loop7','source':{'inode':73}}
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','expected_image':{'inode':73},'loop':'/dev/loop7',
                      'client':self.client,'cli_sha256':'a'*64,'helper_sha256':'b'*64,'watcher':None}
        module='lurker_lab.suites.linux.linux_lease_admission.'
        self.enterContext(patch(module+'guard_owner',return_value=self.owner))
        self.enterContext(patch(module+'observe_linux_loop',return_value=self.loop))
        self.enterContext(patch(module+'trusted_process_executable',side_effect=lambda pid,path,sha:{'path':path,'sha256':sha,'inode':pid}))
        self.enterContext(patch('pathlib.Path.iterdir',return_value=iter([Path('/proc/100002')])) )
        self.enterContext(patch('os.readlink',return_value='/usr/lib/lurker/bin/lurker-helper'))
        self.enterContext(patch(module+'linux_helper_lease_role',return_value={'path':'/private/control.sock','uid':1000}))
        self.enterContext(patch(module+'linux_process_identity',return_value=self.helper))
        self.join=self.enterContext(patch(module+'linux_lease_source_peer',return_value={'source':{'inode':73},'client':self.client,'helper':self.helper}))

    def test_exact_installed_helper_and_native_join_supply_one_admitted_lease(self):
        value=observe_cli_loop_lease(self.request)
        self.assertEqual(value['lease']['helper_executable']['path'],'/usr/lib/lurker/bin/lurker-helper')
        self.assertEqual(value['lease']['client_executable']['sha256'],'a'*64)
        self.join.assert_called_once_with(self.client,self.helper,{'inode':73},self.loop)

    def test_different_source_or_peer_does_not_turn_a_matching_helper_filename_into_ownership(self):
        self.join.side_effect=ValueError('different source or control peer')
        with self.assertRaises(ValueError):observe_cli_loop_lease(self.request)

    def test_foreign_client_uid_or_extra_selectors_refuse_before_native_join(self):
        for value in (self.request|{'client':self.client|{'uids':[0]*4}},self.request|{'command':'untrusted'},
                      self.request|{'schema':True},self.request|{'helper_sha256':'bad'}):
            with self.assertRaises(ValueError):observe_cli_loop_lease(value)
        self.join.assert_not_called()

    def test_held_pidfd_witness_must_belong_to_the_original_cli_guardian(self):
        watcher={'process':{'pid':100000,'uids':[1000]*4},'fd':9}
        with patch('lurker_lab.suites.linux.linux_lease_admission.linux_pidfd_witness',return_value={'authority':'kernel-pidfd'}) as witness:
            value=observe_cli_loop_lease(self.request|{'watcher':watcher})
            self.assertEqual(value['lease']['watcher'],{'authority':'kernel-pidfd'})
            witness.assert_called_once_with(watcher['process'],9,self.helper)

    def test_foreign_watcher_or_missing_held_descriptor_cannot_claim_original_guardian(self):
        for watcher in ({'process':{'pid':100003,'uids':[1000]*4},'fd':9},
                        {'process':{'pid':100000,'uids':[0]*4},'fd':9},{'process':{'pid':100000,'uids':[1000]*4}}):
            with patch('pathlib.Path.iterdir',return_value=iter([Path('/proc/100002')])), \
                 patch('lurker_lab.suites.linux.linux_lease_admission.linux_pidfd_witness') as witness:
                with self.assertRaises(ValueError):observe_cli_loop_lease(self.request|{'watcher':watcher})
                witness.assert_not_called()


class FrozenCliLeaseSourceControls(unittest.TestCase):
    def test_frozen_stdlib_observer_refuses_bad_input_without_mutation_or_sdk_import(self):
        source=administrator_cli_lease_source();compile(source,'<native-cli-lease>','exec')
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','LOOP_CONFIGURE','os.kill'):
            self.assertNotIn(forbidden,source)
        self.assertLess(len(source.encode()),128*1024)
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',cwd=directory,capture_output=True)
            self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'native CLI lease admission refused'))
            self.assertEqual(result.stderr,b'');self.assertEqual(list(Path(directory).iterdir()),[])
