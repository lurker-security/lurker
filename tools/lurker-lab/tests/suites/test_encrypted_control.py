import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.storage.encrypted_control import (administrator_encrypted_control_source,
                                                administrator_encrypted_inspect_source,encrypted_control_operation)


class EncryptedControlProgramControls(unittest.TestCase):
    def test_root_supervisor_is_frozen_stdlib_and_has_no_sdk_or_mutable_library_import(self):
        for source in (administrator_encrypted_control_source(),administrator_encrypted_inspect_source()):
            compile(source,'<native-encrypted-control>','exec');self.assertLess(len(source.encode()),128*1024)
            for text in ('import lurker_lab','from lurker_lab','ctypes.CDLL','shutil.rmtree','.kill(','.terminate('):
                self.assertNotIn(text,source)

    def test_bad_secret_packets_refuse_without_echoing_or_persisting_any_request_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            for source in (administrator_encrypted_control_source(),administrator_encrypted_inspect_source()):
                for packet in (b'{}',b'{"schema":1,"schema":1}',b'x'*16385):
                    result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=packet,cwd=directory,capture_output=True)
                    self.assertEqual(result.returncode,1);value=json.loads(result.stdout)
                    self.assertTrue(value.get('ok') is False or value.get('state')=='refused')
                    self.assertEqual(result.stderr,b'');self.assertEqual(list(Path(directory).iterdir()),[])

    def test_an_arbitrary_command_path_or_device_selector_cannot_enter_a_control_request(self):
        with patch('lurker_lab.suites.storage.encrypted_control.guard_owner') as guard:
            for request in ({'schema':True,'action':'create','lock':{},'passphrase':'private-fixture-credential'},
                            {'schema':1,'action':'create','lock':{},'passphrase':'private-fixture-credential','image':'/dev/sda'},
                            {'schema':1,'action':'unmount','lock':{},'retire':True,'force':True},
                            {'schema':1,'action':'execute','lock':{},'command':['forbidden']}):
                with self.assertRaises(ValueError):encrypted_control_operation(request)
            guard.assert_not_called()
