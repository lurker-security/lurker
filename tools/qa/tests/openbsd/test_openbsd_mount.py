import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.openbsd.openbsd_mount import administrator_mount_source, observe_openbsd_mount


class OpenBsdMountAuthorityControls(unittest.TestCase):
    def test_frozen_source_compiles_without_loading_a_mutable_package_or_library(self):
        source=administrator_mount_source()
        compile(source,'<openbsd-native-mount>','exec')
        self.assertLess(len(source.encode()),128*1024)
        self.assertNotIn('from lurker_lab',source)
        self.assertNotIn('import lurker_lab',source)
        self.assertNotIn('subprocess',source)
        self.assertIn('ctypes.CDLL(None',source)

    def test_foreign_or_unprivileged_runtime_and_extra_request_fields_refuse_before_open(self):
        for uid,system,request in ((1000,'OpenBSD',{'schema':1,'lock':{},'path':'/'}),
                                   (0,'Linux',{'schema':1,'lock':{},'path':'/'}),
                                   (0,'OpenBSD',{'schema':1,'lock':{},'path':'/','command':'forbidden'}),
                                   (0,'OpenBSD',{'schema':True,'lock':{},'path':'/'})):
            with patch('os.geteuid',return_value=uid), patch('platform.system',return_value=system), \
                 patch('platform.machine',return_value='amd64'), patch('lurker_lab.suites.openbsd.openbsd_mount.open_mount_directory') as opening:
                with self.assertRaises(ValueError):
                    observe_openbsd_mount(request)
                opening.assert_not_called()

    def test_original_lock_must_authorize_even_a_read_only_root_directory_observation(self):
        with patch('os.geteuid',return_value=0), patch('platform.system',return_value='OpenBSD'), \
             patch('platform.machine',return_value='amd64'), patch('lurker_lab.suites.openbsd.openbsd_mount.guard_owner',side_effect=ValueError('different owner')) as guard, \
             patch('lurker_lab.suites.openbsd.openbsd_mount.open_mount_directory') as opening:
            with self.assertRaisesRegex(ValueError,'different owner'):
                observe_openbsd_mount({'schema':1,'lock':{'token':'original'},'path':'/'})
        guard.assert_called_once_with({'token':'original'})
        opening.assert_not_called()

    def test_invalid_fixed_program_request_returns_one_bounded_refusal_without_file_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            for packet in (b'{}',b'{"schema":1,"schema":1}',b'x'*16385):
                result=subprocess.run([sys.executable,'-I','-S','-B','-c',administrator_mount_source()],
                                      input=packet,cwd=directory,capture_output=True)
                self.assertEqual(result.returncode,1)
                value=json.loads(result.stdout)
                self.assertEqual((value['schema'],value['state'],value['error']),(1,'refused','native mount observation refused'))
                self.assertEqual(result.stderr,b'')
                self.assertEqual(list(Path(directory).iterdir()),[])
