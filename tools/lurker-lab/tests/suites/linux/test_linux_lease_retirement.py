"""Original-process absence controls; no installed-product qualification."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_lease_retirement import administrator_lease_absence_source,observe_lease_helper_absence


class LeaseAbsenceControls(unittest.TestCase):
    def setUp(self):
        self.owner={'uid':1000,'boot':'original'}
        self.guardian={'schema':1,'system':'Linux','birth_authority':'proc-start-ticks','boot':'original','pid':73,
                       'state':'S','ppid':1,'process_group':73,'session':73,'start_ticks':700,
                       'uids':[1000]*4,'gids':[1000]*4,'namespaces':{'mnt':'mnt:[3]'}}
        self.helper=self.guardian|{'pid':74,'uids':[0]*4,'gids':[0]*4,'start_ticks':701}
        self.request={'schema':1,'lock':self.owner,'guardian':self.guardian,'helper':self.helper}
        self.enterContext(patch('lurker_lab.suites.linux.linux_lease_retirement.guard_owner',return_value=self.owner))
        self.identity=self.enterContext(patch('lurker_lab.suites.linux.linux_lease_retirement.linux_process_identity',return_value=self.guardian))
        self.absence=self.enterContext(patch('lurker_lab.suites.linux.linux_lease_retirement.linux_original_process_absence',
                     return_value={'schema':1,'pid':74,'boot':'original','original_start_ticks':701,'state':'absent','original_absent':True}))

    def test_absence_comes_from_the_original_native_process_reader(self):
        self.assertEqual(observe_lease_helper_absence(self.request)['helper'],self.absence.return_value)
        self.absence.assert_called_once_with(self.helper)

    def test_live_or_zombie_is_published_as_present_and_metadata_errors_never_mean_absence(self):
        self.absence.return_value={'schema':1,'pid':74,'boot':'original','original_start_ticks':701,'state':'present','original_absent':False}
        self.assertFalse(observe_lease_helper_absence(self.request)['helper']['original_absent'])
        self.absence.side_effect=PermissionError('unavailable original process metadata')
        with self.assertRaises(PermissionError):observe_lease_helper_absence(self.request)

    def test_foreign_originals_or_extra_selectors_refuse_before_absence(self):
        for value in (self.request|{'schema':True},self.request|{'command':'untrusted'},
                      self.request|{'helper':self.helper|{'uids':[1000]*4}},
                      self.request|{'helper':self.helper|{'boot':'other'}},self.request|{'helper':self.helper|{'start_ticks':True}},
                      self.request|{'guardian':self.guardian|{'pid':75}}):
            with self.assertRaises(ValueError):observe_lease_helper_absence(value)
        self.absence.assert_not_called()


class FrozenLeaseAbsenceControls(unittest.TestCase):
    def test_frozen_source_refuses_unknown_input_without_mutation_or_sdk_import(self):
        source=administrator_lease_absence_source();compile(source,'<lease-absence>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','LOOP_CONFIGURE'):
            self.assertNotIn(forbidden,source)
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',cwd=directory,capture_output=True)
            self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'native lease absence refused'))
            self.assertEqual(result.stderr,b'');self.assertEqual(list(Path(directory).iterdir()),[])
