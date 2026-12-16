from datetime import timedelta
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.file_crypto.isolation_loader import IsolationLoaderQuery
from lurker_lab.common.checks.native_probe import NativeProbeTimeout


class IsolationLoaderControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.evidence, self.logs = [], {}
        self.case = SimpleNamespace(guard=Mock(), work=self.root, retained=[], cleanup='not-needed',
            plan={'deadline':utc_text(utc_now()+timedelta(hours=1))},
            add_evidence=lambda name,value:self.evidence.append((name,value)), add_log=self.log)
        self.query = IsolationLoaderQuery(self.case)

    def log(self,name,data):
        self.logs[name] = data
        return 'logs/'+name+'.txt'

    def test_real_native_query_keeps_stderr_separate_from_loader_output(self):
        result = self.query([sys.executable,'-I','-S','-c',"import os;os.write(1,b'public stdout\\n');os.write(2,b'public stderr\\n')"])
        self.assertEqual(result,{'exit':0,'stdout':'public stdout\n','stderr':'public stderr\n'})
        self.assertEqual(self.logs['isolation-loader-1-stderr'],b'public stderr\n')
        self.assertEqual(len(self.evidence),1)
        self.assertEqual(self.case.retained,[])

    def test_timeout_preserves_original_native_process_without_relaunch_or_signal(self):
        activity = {'pid':123,'signature':'original birth','signature_tz':'UTC','argv':['/usr/bin/ldd','/installed/cli']}
        with patch('lurker_lab.suites.file_crypto.isolation_loader.native_query',side_effect=NativeProbeTimeout(activity)) as native:
            with self.assertRaises(NativeProbeTimeout):
                self.query(activity['argv'])
        native.assert_called_once()
        retained = self.case.retained[0]
        self.assertEqual((retained['pid'],retained['signature'],retained['reason']),(123,'original birth','timeout'))
        self.assertEqual(self.case.cleanup,'unknown')

    def test_unknown_native_observation_keeps_its_journal_without_fabricating_a_pid(self):
        with patch('lurker_lab.suites.file_crypto.isolation_loader.native_query',side_effect=ValueError('identity unavailable')):
            with self.assertRaises(ValueError):
                self.query(['/usr/bin/ldd','/installed/cli'])
        self.assertEqual(self.case.retained[0]['kind'],'native-query')
        self.assertNotIn('pid',self.case.retained[0])

    def test_expired_round_refuses_before_any_native_query(self):
        self.case.plan['deadline'] = utc_text(utc_now()-timedelta(seconds=1))
        with patch('lurker_lab.suites.file_crypto.isolation_loader.native_query') as native,self.assertRaises(TimeoutError):
            self.query(['/usr/bin/ldd','/installed/cli'])
        native.assert_not_called()
        self.assertEqual(self.case.retained,[])
