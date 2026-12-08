import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from lurker_lab.common.jobs import live_identity
from lurker_lab.suites.native_probe import NativeProbeTimeout, _probe_children, native_query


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
