import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from lurker_lab.common.transport.jobs import live_identity
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, _probe_children, native_query


class NativeInspectionControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_separate_streams_and_terminal_process_are_bound_to_the_original_intent(self):
        argv = [sys.executable, '-I', '-B', '-c', "import sys;print('native stdout');print('native stderr',file=sys.stderr)"]
        value = native_query(self.root, 'observation', argv)
        self.assertEqual(value['exit'], 0)
        self.assertEqual(Path(value['stdout']['path']).read_bytes(), b'native stdout\n')
        self.assertEqual(Path(value['stderr']['path']).read_bytes(), b'native stderr\n')
        self.assertEqual(json.loads((self.root/'observation/result.json').read_bytes()), value)
        self.assertEqual(json.loads((self.root/'observation/intent.json').read_bytes())['argv'], argv)
        self.assertFalse(live_identity(value['process']))
        with self.assertRaises(FileExistsError):
            native_query(self.root, 'observation', argv)

    def test_deadline_retains_the_same_live_child_until_its_natural_exit(self):
        argv = [sys.executable, '-I', '-B', '-c', "import time;time.sleep(2);print('natural completion')"]
        with self.assertRaises(NativeProbeTimeout) as raised:
            native_query(self.root, 'deadline', argv, timeout=1)
        activity = raised.exception.activity
        self.assertTrue(live_identity(activity))
        self.assertEqual(json.loads((self.root/'deadline/retained.json').read_bytes()), activity)
        child = next(child for child in _probe_children if child.pid == activity['pid'])
        child.wait(timeout=5)
        _probe_children.remove(child)
        self.assertFalse(live_identity(activity))
        self.assertEqual((self.root/'deadline/stdout').read_bytes(), b'natural completion\n')
        self.assertFalse((self.root/'deadline/result.json').exists())

    def test_an_explicit_descriptor_is_passed_to_the_original_child(self):
        path = self.root / 'supplied-device'
        path.write_bytes(b'fixed native input')
        with path.open('rb') as device:
            argv = [sys.executable, '-I', '-B', '-c',
                    "import os,sys;sys.stdout.buffer.write(os.read(int(sys.argv[1]), 32))", str(device.fileno())]
            value = native_query(self.root, 'inherited-descriptor', argv, pass_fds=(device.fileno(),))
        self.assertEqual(value['exit'], 0)
        self.assertEqual(Path(value['stdout']['path']).read_bytes(), b'fixed native input')

    def test_size_limit_failure_preserves_the_completed_native_outputs(self):
        argv = [sys.executable, '-I', '-B', '-c', "print('native output exceeds the inert limit')"]
        with self.assertRaisesRegex(ValueError, 'size limit'):
            native_query(self.root, 'size', argv, limit=8)
        self.assertTrue((self.root/'size/intent.json').is_file())
        self.assertTrue((self.root/'size/process.json').is_file())
        self.assertGreater((self.root/'size/stdout').stat().st_size, 8)
        self.assertFalse((self.root/'size/result.json').exists())

    def test_native_scratch_uses_the_private_operation_directory_instead_of_parent_or_global_tmp(self):
        code='import json,tempfile;f=tempfile.NamedTemporaryFile();f.write(b"public compiler scratch");f.flush();print(json.dumps({"directory":tempfile.gettempdir(),"file":f.name}));f.close()'
        with patch.dict(os.environ,{'TMPDIR':'/unavailable-parent-scratch'}):
            value=native_query(self.root,'private-scratch',[sys.executable,'-I','-B','-c',code])
        self.assertEqual(value['exit'],0)
        scratch=json.loads(Path(value['stdout']['path']).read_bytes())
        self.assertEqual(Path(scratch['directory']),self.root.resolve()/'private-scratch')
        self.assertEqual(Path(scratch['file']).parent,Path(scratch['directory']))
        self.assertFalse(Path(scratch['file']).exists())

    def test_start_hook_receives_the_actual_original_handle_after_native_birth_publication(self):
        captured=[];release=self.root/'on-start-release'
        def started(process,identity):
            try:
                self.assertIsNone(process.poll());self.assertEqual(process.pid,identity['pid'])
                self.assertEqual(set(identity),{'pid','signature','signature_tz'})
                self.assertTrue(live_identity(identity));captured.append((process,dict(identity)))
                saved=json.loads((self.root/'start-hook/process.json').read_bytes())
                self.assertEqual(saved['pid'],process.pid);identity['pid']=1
            finally:release.touch()
        code='import pathlib,sys,time\nwhile not pathlib.Path(sys.argv[1]).exists():time.sleep(0.005)'
        value=native_query(self.root,'start-hook',[sys.executable,'-I','-B','-c',code,str(release)],on_start=started)
        self.assertEqual(len(captured),1);process,identity=captured[0]
        self.assertEqual((process.returncode,value['exit']),(0,0));self.assertEqual(value['process']['pid'],identity['pid'])
        self.assertEqual(value['process']['signature'],identity['signature'])

    def test_start_hook_failure_waits_only_the_original_child_and_preserves_its_first_error(self):
        captured=[]
        def broken(process,identity):captured.append(process);raise ValueError('inert original start hook failed')
        with self.assertRaisesRegex(ValueError,'original start hook failed'):
            native_query(self.root,'failed-hook',[sys.executable,'-I','-B','-c','import time;time.sleep(0.1)'],on_start=broken)
        self.assertEqual(len(captured),1);self.assertEqual(captured[0].poll(),0)
        self.assertTrue((self.root/'failed-hook/process.json').is_file());self.assertFalse((self.root/'failed-hook/result.json').exists())

    def test_start_hook_failure_retains_a_still_live_original_handle_without_signaling_or_restarting(self):
        captured=[];release=self.root/'retained-hook-release'
        def broken(process,identity):captured.append(process);raise ValueError('inert original hook refused')
        code='import pathlib,sys,time\nwhile not pathlib.Path(sys.argv[1]).exists():time.sleep(0.005)'
        try:
            with self.assertRaisesRegex(ValueError,'original hook refused'):
                native_query(self.root,'retained-hook',[sys.executable,'-I','-B','-c',code,str(release)],timeout=1,on_start=broken)
            process=captured[0]
            self.assertIsNone(process.poll());self.assertIn(process,_probe_children)
            first=(self.root/'retained-hook/process.json').read_bytes()
        finally:
            release.touch()
            for process in captured:
                process.wait(timeout=5)
                if process in _probe_children:_probe_children.remove(process)
        self.assertEqual((process.returncode,(self.root/'retained-hook/process.json').read_bytes()),(0,first))
        self.assertFalse((self.root/'retained-hook/result.json').exists())

    def test_noncallable_start_hook_refuses_before_any_journal_or_dispatch(self):
        with patch('subprocess.Popen',side_effect=AssertionError('invalid hook must not dispatch')) as started:
            for value in (True,'callback',{}):
                with self.assertRaises(ValueError):native_query(self.root,'invalid-hook',[sys.executable],on_start=value)
            started.assert_not_called();self.assertFalse((self.root/'invalid-hook').exists())

    def test_failed_birth_publication_still_delivers_the_actual_handle_without_inventing_an_identity(self):
        captured=[]
        def started(process,identity):captured.append((process,identity))
        with patch('subprocess.run',side_effect=OSError('inert ps metadata unavailable')):
            with self.assertRaisesRegex(OSError,'metadata unavailable'):
                native_query(self.root,'unavailable-birth',[sys.executable,'-I','-B','-c','import time;time.sleep(0.2)'],on_start=started)
        self.assertEqual(len(captured),1);process,identity=captured[0]
        self.assertEqual(identity,{'pid':process.pid,'signature':None,'signature_tz':'UTC'})
        self.assertEqual(process.poll(),0);self.assertFalse((self.root/'unavailable-birth/result.json').exists())
