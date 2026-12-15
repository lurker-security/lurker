"""Worker refusal and terminal-publication controls without native mounts."""

import contextlib
import io
import json
import os
from pathlib import Path
import platform
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.suites.storage.payload_control_worker import control_manifest, main
from lurker_lab.suites.storage.mounted_namespace import NamespaceFailure


class PayloadControlWorkerControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve();self.path=self.root/'manifest.json'
        self.manifest={'schema':1,'uid':os.getuid(),'system':platform.system(),'inputs':str(self.root/'inputs'),
                       'journal':str(self.root/'worker'),'compiler':'/usr/bin/cc','sudo':'/usr/bin/sudo'}
        self.path.write_text(json.dumps(self.manifest))

    def test_foreign_user_and_physical_mac_are_refused_before_mount_io(self):
        for fields in ({'uid':os.getuid()+1},{'system':'Darwin'},{'schema':True},{'sudo':'/tmp/untrusted-sudo'}):
            self.path.write_text(json.dumps(self.manifest|fields))
            with self.assertRaises(ValueError):control_manifest(str(self.path))
        self.assertFalse((self.root/'worker').exists())

    def test_administrator_worker_is_refused_before_reading_manifest(self):
        with patch('os.geteuid',return_value=0),self.assertRaises(ValueError):control_manifest(str(self.root/'missing'))

    def test_namespace_profile_is_explicit_and_unknown_profiles_are_refused(self):
        self.assertEqual(control_manifest(str(self.path))['profile'],'payload-v1')
        self.path.write_text(json.dumps(self.manifest|{'profile':'namespace-v1'}))
        self.assertEqual(control_manifest(str(self.path))['profile'],'namespace-v1')
        self.path.write_text(json.dumps(self.manifest|{'profile':'privacy-v1'}))
        self.assertEqual(control_manifest(str(self.path))['profile'],'privacy-v1')
        self.path.write_text(json.dumps(self.manifest|{'profile':'sqlite-v1'}))
        self.assertEqual(control_manifest(str(self.path))['profile'],'sqlite-v1')
        self.path.write_text(json.dumps(self.manifest|{'profile':'all-unimplemented'}))
        with self.assertRaises(ValueError):control_manifest(str(self.path))

    def test_failure_emits_predefined_report_without_exception_text(self):
        stream=io.StringIO();action=Mock(side_effect=ValueError('unpublished diagnostic'))
        with patch('lurker_lab.suites.storage.payload_control_worker.run_control',action),contextlib.redirect_stdout(stream):
            code=main([str(self.path),'/not-accessed',json.dumps({'uid':os.getuid()})])
        value=json.loads(stream.getvalue())
        self.assertEqual((code,value['status'],value['error_type']),(1,'FAIL','ValueError'))
        self.assertTrue(value['native_children_terminal'])
        self.assertFalse(value['product_qualification'])
        self.assertNotIn('unpublished diagnostic',stream.getvalue())

    def test_original_timed_out_inspection_child_is_waited_without_signal(self):
        child=Mock();stream=io.StringIO()
        with patch('lurker_lab.suites.storage.payload_control_worker.native_probe._probe_children',[child]),contextlib.redirect_stdout(stream):
            code=main([])
        self.assertEqual(code,1)
        child.wait.assert_called_once_with();child.kill.assert_not_called();child.terminate.assert_not_called()
        self.assertTrue(json.loads(stream.getvalue())['native_children_terminal'])

    def test_failed_namespace_receipt_is_published_separately_from_data_phases(self):
        receipt={'schema':1,'phase':'namespace','status':'FAIL','first_failure':'rename-file','actions':[]}
        stream=io.StringIO()
        with patch('lurker_lab.suites.storage.payload_control_worker.run_control',side_effect=NamespaceFailure(receipt)),contextlib.redirect_stdout(stream):
            code=main([str(self.path),'/not-accessed',json.dumps({'uid':os.getuid()})])
        value=json.loads(stream.getvalue())
        self.assertEqual((code,value['status'],value['namespace']),(1,'FAIL',receipt))
        self.assertEqual(value['phases'],[])
