"""Two-role S04 retirement controls, without installed application execution."""

import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_helper_retirement import administrator_helper_absence_source,observe_helper_process_absence


class HelperRetirementControls(unittest.TestCase):
    def setUp(self):
        self.owner={'uid':1000,'boot':'original'}
        self.guardian={'pid':73,'uids':[1000]*4,'boot':'original','namespaces':{},'state':'S'}
        self.workflow=self.guardian|{'pid':74,'ppid':73,'uids':[0]*4}
        self.lease=self.workflow|{'pid':75,'ppid':74}
        self.request={'schema':1,'lock':self.owner,'guardian':self.guardian,
                      'processes':{'workflow':self.workflow,'lease':self.lease}}
        module='lurker_lab.suites.linux.linux_helper_retirement.'
        self.enterContext(patch(module+'guard_owner',return_value=self.owner))
        self.observe=self.enterContext(patch(module+'observe_lease_helper_absence',side_effect=lambda request:
                {'helper':{'pid':request['helper']['pid'],'state':'present','original_absent':False}}))

    def test_each_original_root_role_receives_an_independent_absence_query(self):
        result=observe_helper_process_absence(self.request)
        self.assertEqual(result['processes'],{'workflow':{'pid':74,'state':'present','original_absent':False},
                                             'lease':{'pid':75,'state':'present','original_absent':False}})
        self.assertEqual(self.observe.call_count,2)
        self.assertEqual(self.observe.call_args_list[0].args[0]['guardian'],self.guardian)
        self.assertEqual(self.observe.call_args_list[1].args[0]['helper'],self.lease)

    def test_one_absent_role_never_turns_the_other_present_role_into_success(self):
        self.observe.side_effect=lambda request:{'helper':{'pid':request['helper']['pid'],
                                                  'original_absent':request['helper']['pid']==75}}
        result=observe_helper_process_absence(self.request)
        self.assertFalse(result['processes']['workflow']['original_absent'])
        self.assertTrue(result['processes']['lease']['original_absent'])

    def test_missing_swapped_duplicate_foreign_or_reparented_roles_refuse_before_absence_queries(self):
        for processes in ({'lease':self.lease},{'workflow':self.lease,'lease':self.workflow},
                          {'workflow':self.workflow,'lease':self.workflow},
                          {'workflow':self.workflow|{'uids':[1000]*4},'lease':self.lease},
                          {'workflow':self.workflow,'lease':self.lease|{'ppid':1}},
                          {'workflow':self.workflow,'lease':self.lease|{'boot':'foreign'}}):
            with self.assertRaises(ValueError):observe_helper_process_absence(self.request|{'processes':processes})
        self.observe.assert_not_called()

    def test_extra_request_fields_and_boolean_schema_cannot_select_arbitrary_roles(self):
        for changes in ({'command':'untrusted'},{'schema':True},{'processes':[]}):
            with self.assertRaises(ValueError):observe_helper_process_absence(self.request|changes)
        self.observe.assert_not_called()

    def test_unavailable_native_metadata_is_not_replaced_with_absence(self):
        self.observe.side_effect=PermissionError('metadata unavailable')
        with self.assertRaises(PermissionError):observe_helper_process_absence(self.request)


class FrozenHelperRetirementControls(unittest.TestCase):
    def test_frozen_program_refuses_bad_input_without_mutation_sdk_import_or_secret_output(self):
        source=administrator_helper_absence_source();compile(source,'<helper-retirement>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','os.fork','ctypes.CDLL'):
            self.assertNotIn(forbidden,source)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',capture_output=True)
        self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'native private-helper retirement refused'))
        self.assertEqual(result.stderr,b'')
