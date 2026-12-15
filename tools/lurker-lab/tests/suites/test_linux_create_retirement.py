"""Create-process retirement controls; no installed application executes."""

import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_create_retirement import administrator_create_absence_source,observe_create_process_absence


class CreateRetirementControls(unittest.TestCase):
    def setUp(self):
        self.owner={'uid':1000,'boot':'original'}
        self.guardian={'pid':73,'uids':[1000]*4,'boot':'original','namespaces':{},'state':'S'}
        self.processes={'format':self.guardian|{'pid':74},'initialize':self.guardian|{'pid':75,'uids':[0]*4}}
        self.request={'schema':1,'lock':self.owner,'guardian':self.guardian,'processes':self.processes}
        module='lurker_lab.suites.linux.linux_create_retirement.'
        self.enterContext(patch(module+'guard_owner',return_value=self.owner))
        self.enterContext(patch(module+'linux_process_identity',return_value=self.guardian))
        self.absence=self.enterContext(patch(module+'linux_original_process_absence',side_effect=lambda original:
                                   {'pid':original['pid'],'original_absent':True}))

    def test_both_original_process_roles_require_independent_absence_observations(self):
        value=observe_create_process_absence(self.request)
        self.assertEqual(value['processes'],{'format':{'pid':74,'original_absent':True},'initialize':{'pid':75,'original_absent':True}})
        self.assertEqual(self.absence.call_count,2)
        self.absence.side_effect=lambda original:{'pid':original['pid'],'original_absent':original['pid']==75}
        self.assertFalse(observe_create_process_absence(self.request)['processes']['format']['original_absent'])

    def test_swapped_missing_foreign_or_arbitrary_process_roles_refuse_before_observation(self):
        for changed in (self.request|{'processes':{'format':self.processes['format']}},
                        self.request|{'processes':self.processes|{'initialize':self.processes['format']}},
                        self.request|{'processes':self.processes|{'format':self.processes['initialize']}},
                        self.request|{'guardian':self.guardian|{'boot':'other'}},self.request|{'command':'untrusted'}):
            with self.assertRaises(ValueError):observe_create_process_absence(changed)
        self.absence.assert_not_called()


class FrozenCreateRetirementControls(unittest.TestCase):
    def test_frozen_read_only_source_refuses_bad_input_without_sdk_import(self):
        source=administrator_create_absence_source();compile(source,'<create-retirement>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','os.fork'):
            self.assertNotIn(forbidden,source)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',capture_output=True)
        self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'native create retirement refused'))
        self.assertEqual(result.stderr,b'')
