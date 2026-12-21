"""Synthetic lifecycle cleanup controls; no installed product execution."""

from datetime import timedelta
import copy
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,call,patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case,CaseFailed
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe
from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke


class StorageSmokeCleanupControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.enterContext(patch('platform.system',return_value='Linux'))
        self.identity=SimpleNamespace(system='Linux',uid=os.getuid())
        recipe=storage_smoke_recipe('debian','S03');planned={'key':recipe['key'],
            'recipe_sha256':hashlib.sha256(json_bytes(recipe)).hexdigest(),'assertions':[v['id'] for v in recipe['assertions']]}
        self.case=Case({'deadline':utc_text(utc_now()+timedelta(minutes=10))},planned,recipe,'1'*64,self.root/'results',self.root/'work')
        self.before={'valid':True,'schema':1,'mounts':[],'devices':[]}
        self.inventory=self.enterContext(patch('lurker_lab.suites.storage.storage_smoke_cleanup.capture_storage',return_value=(None,self.before)))
        self.frontend=SimpleNamespace(cleanup_close=Mock(return_value={'status':'completed','exit':0,'retained':False,'protocol_valid':True}))
        self.fixture=SimpleNamespace(transaction='a'*32,uncertain=False,sequence=3,state={'status':'open','next_phase':0})
        def native(action,**kwargs):
            if action=='observe-close-write':self.fixture.state={'status':'closed','next_phase':1}
            elif action=='retire':self.fixture.state={'status':'retired','next_phase':self.fixture.state['next_phase']}
            else:raise AssertionError('unexpected cleanup operation')
            return {'state':dict(self.fixture.state)}
        self.fixture.call=Mock(side_effect=native)

    def test_original_helper_failure_stays_in_the_report_after_preservation(self):
        recipe = storage_smoke_recipe('debian', 'S04')
        planned = dict(key=recipe['key'], recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                       assertions=[row['id'] for row in recipe['assertions']])
        self.case = Case(self.case.plan, planned, recipe, '1'*64, self.root/'results', self.root/'work')
        for step in recipe['assertions']:
            if step['id'] == 'create-response-ok':
                with self.assertRaises(CaseFailed):
                    self.case.check(step['id'], False)
                break
            self.case.check(step['id'], step['expected'])
        self.fixture.claim = dict(source_parent=str(self.case.work))
        self.fixture.state = dict(status='prepared', next_phase=0)
        self.fixture.call = Mock(return_value=dict(state=dict(status='retired')))
        self.frontend.failed_source = dict(inode=17)
        self.assertTrue(self.cleanup()['clean'])
        self.fixture.call.assert_called_once_with('preserve-stage', cleanup=True)
        self.assertEqual(self.fixture.failed_source, self.frontend.failed_source)
        self.assertEqual(self.case.status, 'FAIL')

    def failed_payload(self):
        while self.case.recipe['assertions'][len(self.case.steps)]['id']!='payload-write-write-bitcoin-pdf':
            assertion=self.case.recipe['assertions'][len(self.case.steps)];self.case.check(assertion['id'],assertion['expected'])
        with self.assertRaises(CaseFailed):self.case.check('payload-write-write-bitcoin-pdf',False)

    def cleanup(self):return cleanup_storage_smoke(self.case,SimpleNamespace(),self.identity,{},self.frontend,self.fixture,self.before)

    def test_payload_failure_permits_one_normal_close_then_observed_release_and_retirement(self):
        self.failed_payload();original=copy.deepcopy(self.case.steps);result=self.cleanup()
        self.assertTrue(result['clean']);self.assertEqual(self.case.cleanup,'clean');self.assertEqual(self.case.status,'FAIL')
        self.assertEqual(self.case.steps,original);self.frontend.cleanup_close.assert_called_once_with('write')
        self.assertEqual(self.fixture.call.call_args_list,[call('observe-close-write',cleanup=True),call('retire',cleanup=True)])
        with self.assertRaises(ValueError):self.cleanup()

    def test_retained_process_prevents_close_retirement_and_inventory_dispatch(self):
        self.failed_payload();self.case.retained.append({'kind':'process','pid':2001,'reason':'timeout'})
        result=self.cleanup();self.assertFalse(result['clean']);self.assertEqual(self.case.cleanup,'retained')
        self.frontend.cleanup_close.assert_not_called();self.fixture.call.assert_not_called();self.inventory.assert_not_called()

    def test_uncertain_fixture_does_not_use_saved_state_to_authorize_cleanup(self):
        self.failed_payload();self.fixture.uncertain=True
        self.assertFalse(self.cleanup()['clean']);self.fixture.call.assert_not_called();self.frontend.cleanup_close.assert_not_called()

    def test_failed_or_retained_close_cannot_proceed_to_native_release_or_retirement(self):
        self.failed_payload();self.frontend.cleanup_close.return_value.update(exit=1)
        result=self.cleanup();self.assertTrue(result['close_attempted']);self.assertFalse(result['close_completed'])
        self.fixture.call.assert_not_called();self.inventory.assert_not_called();self.assertTrue(self.case.retained)

    def test_closed_source_retires_without_repeating_any_product_command(self):
        self.fixture.state={'status':'closed','next_phase':3};result=self.cleanup()
        self.assertTrue(result['clean']);self.frontend.cleanup_close.assert_not_called()
        self.fixture.call.assert_called_once_with('retire',cleanup=True)

    def test_native_retirement_refusal_preserves_first_failure_and_retains_the_fixture(self):
        self.failed_payload();original=copy.deepcopy(self.case.steps);self.fixture.state={'status':'prepared','next_phase':0}
        self.fixture.call.side_effect=ValueError('unbound source must be retained')
        self.assertFalse(self.cleanup()['clean']);self.assertEqual(self.case.steps,original);self.assertTrue(self.case.retained)
        self.frontend.cleanup_close.assert_not_called()

    def test_inventory_mismatch_retains_machine_ownership_even_after_source_retirement(self):
        self.fixture.state={'status':'closed','next_phase':3};self.inventory.return_value=(None,self.before|{'devices':[{'unexpected':True}]})
        result=self.cleanup();self.assertTrue(result['retired']);self.assertFalse(result['inventory_restored'])
        self.assertEqual(self.case.cleanup,'retained');self.assertTrue(self.case.retained)

    def test_freebsd_uses_the_same_single_normal_close_and_original_retirement(self):
        self.identity.system='FreeBSD'
        self.failed_payload()
        with patch('platform.system',return_value='FreeBSD'):
            result=self.cleanup()
        self.assertTrue(result['clean'])
        self.assertEqual(self.case.status,'FAIL')
        self.frontend.cleanup_close.assert_called_once_with('write')
        self.assertEqual(self.fixture.call.call_args_list,[call('observe-close-write',cleanup=True),call('retire',cleanup=True)])

    def test_a_different_native_system_cannot_use_the_fixture_cleanup(self):
        self.identity.system='FreeBSD'
        with self.assertRaises(ValueError):self.cleanup()
        self.frontend.cleanup_close.assert_not_called()
        self.fixture.call.assert_not_called()
