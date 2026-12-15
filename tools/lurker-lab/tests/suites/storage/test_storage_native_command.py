"""Inert native process controls; all child programs execute as the login user."""

import inspect
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.suites.storage import storage_native_command as module


class StorageNativeCommandControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.enterContext(patch('os.geteuid',return_value=0))
        self.enterContext(patch.object(module,'root_path',side_effect=lambda p,*args:Path(p),create=True))
        self.enterContext(patch.object(module,'save_record',side_effect=self.save,create=True))

    def save(self,path,value):path.write_text(json.dumps(value,sort_keys=True)+'\n')

    def test_private_stdin_and_native_echo_never_enter_any_journal(self):
        secret=b'Native-Private-Command-Secret-89'
        code='import os,sys,tempfile;data=sys.stdin.buffer.read();os.write(1,data);os.write(2,data);raise SystemExit(0 if len(data)==32 and not sys.stdin.isatty() and tempfile.gettempdir()==os.getcwd() else 7)'
        self.assertEqual(len(secret),32)
        result=module.storage_native_command(self.root,'private',[sys.executable,'-c',code],secret)
        self.assertEqual((result['state'],result['exit'],result['input_complete']),('completed',0,True))
        for path in self.root.rglob('*'):
            if path.is_file():self.assertNotIn(secret,path.read_bytes())
        self.assertFalse((self.root/'private/stdout').exists());self.assertFalse((self.root/'private/stderr').exists())
        identity=read_json(self.root/'private/process.json');self.assertTrue(identity['signature']);self.assertEqual(identity['signature_tz'],'UTC')

    def test_deadline_is_immutable_and_original_child_completes_naturally(self):
        marker=self.root/'completed'
        code='import pathlib,sys,time;time.sleep(1.3);pathlib.Path(sys.argv[1]).write_text("completed")'
        with self.assertRaisesRegex(RuntimeError,'original observation deadline'):
            module.storage_native_command(self.root,'slow',[sys.executable,'-c',code,str(marker)],timeout=1)
        self.assertEqual(marker.read_text(),'completed')
        first=read_json(self.root/'slow/observation.json');eventual=read_json(self.root/'slow/eventual.json')
        self.assertEqual((first['state'],first['exit'],eventual['exit']),('timeout',None,0))
        self.assertEqual(first['process'],eventual['process'])

    def test_credential_in_public_metadata_refuses_before_command_journal_creation(self):
        secret=b'Native-Private-Command-Secret-89'
        with self.assertRaisesRegex(ValueError,'public command metadata'):
            module.storage_native_command(self.root,'refused',[sys.executable,'-c','pass',secret.decode()],secret)
        self.assertFalse((self.root/'refused').exists())

    def test_failed_native_exit_is_recorded_without_a_retry_or_output(self):
        with self.assertRaisesRegex(RuntimeError,'command failed'):
            module.storage_native_command(self.root,'failed',[sys.executable,'-c','raise SystemExit(7)'])
        self.assertEqual(read_json(self.root/'failed/observation.json')['exit'],7)
        self.assertEqual(len(list(self.root.iterdir())),1)

    def test_only_an_explicitly_selected_executable_can_have_multiple_links(self):
        trusted = Path(sys.executable).resolve(strict=True)
        def protected_path(path, directory=False, *, single=True):
            if type(path) is str and path == str(trusted) and single:
                raise ValueError('native executable has multiple links')
            return Path(path)

        with patch.object(module, 'root_path', side_effect=protected_path) as check:
            with self.assertRaisesRegex(ValueError, 'multiple links'):
                module.storage_native_command(self.root, 'default', [str(trusted), '-c', 'pass'])
            result = module.storage_native_command(self.root, 'allowed', [str(trusted), '-c', 'pass'],
                                                   allow_executable_hardlinks=True)
        self.assertEqual(result['exit'], 0)
        self.assertEqual(check.call_args_list[1].kwargs, {'single': False})
        self.assertEqual(check.call_args_list[2].args, (trusted,))

    def test_root_program_freezes_only_standard_library_and_has_no_signal_or_output_capture(self):
        source=inspect.getsource(module.storage_native_command)
        compile('import os\n'+source,'<native-private-command>','exec')
        for forbidden in ('import lurker_lab','from lurker_lab','.kill(','.terminate(','stdout=subprocess.PIPE','stderr=subprocess.PIPE'):
            self.assertNotIn(forbidden,source)
