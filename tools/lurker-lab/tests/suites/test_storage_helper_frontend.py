"""Inert case protocol controls; package admission is mocked, not product qualification."""

import json
import os
from pathlib import Path
import platform
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.storage_helper_frontend import HelperStorageFrontend
from lurker_lab.suites.storage_recipe import storage_smoke_recipe


class StorageHelperFrontendControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        self.identity=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid())
        recipe=storage_smoke_recipe('debian','S04')
        self.case=SimpleNamespace(recipe=recipe,planned={'key':recipe['key']},steps=[],status='PASS',retained=[],
                                  work=self.root,guard=Mock(),add_evidence=Mock())
        def check(identifier,value,**details):
            expected=self.case.recipe['assertions'][len(self.case.steps)]
            self.assertEqual(identifier,expected['id'])
            self.assertEqual(json_bytes(value),json_bytes(expected['expected']))
            self.case.steps.append({'id':identifier,'observed':value})
        self.case.check=check
        def admitted(case,state):
            case.check('installed-artifact-match',True);case.check('installed-helper-admitted',True)
            return '/admitted/lurker-helper'
        self.admission=self.enterContext(patch('lurker_lab.suites.storage_helper_frontend.installed_helper',side_effect=admitted))
        self.source=self.enterContext(patch('lurker_lab.suites.storage_helper_frontend.installed_package_unchanged',
                                           return_value={'bytes_match':True,'admin_owned':True}))
        self.enterContext(patch('platform.system',return_value='Linux'))
        self.frontend=HelperStorageFrontend(self.case,SimpleNamespace(),self.identity,{}, {'HOME':str(self.root)})
        path=self.root/'capabilities.json';path.write_text(json.dumps(recipe['parameters']['capabilities']))
        self.case.operation=Mock(return_value={'status':'completed','exit':0,'argv':['/admitted/lurker-helper','capabilities'],
                                              'duration_ms':1,'published_log':'published','log':str(path)})
        self.case.private_json_operation=Mock(return_value={'status':'completed','exit':0,'protocol_valid':True,
                    'argv':['/admitted/lurker-helper','run'],'duration_ms':1,'published_log':'withheld',
                    'response':{'response_valid':True,'ok':True,'error_absent':True,'stderr_empty':True}})

    def complete_until(self,identifier):
        while self.case.recipe['assertions'][len(self.case.steps)]['id']!=identifier:
            step=self.case.recipe['assertions'][len(self.case.steps)]
            self.case.check(step['id'],step['expected'])

    def admit(self):
        self.complete_until('capabilities-completed');self.frontend.capabilities()

    def test_installed_helper_capabilities_are_required_before_any_private_request(self):
        with self.assertRaises(ValueError):self.frontend.command('create','/owned/image','/protected/mount',b'Private-Frontend-Secret')
        with self.assertRaises(ValueError):self.frontend.capabilities()
        self.case.operation.assert_not_called();self.case.private_json_operation.assert_not_called()
        self.admit();self.assertTrue(self.frontend.admitted)

    def test_actual_helper_response_facts_are_imported_in_the_frozen_order(self):
        self.admit();secret=b'Private-Frontend-Secret'
        self.frontend.command('create','/owned/image','/protected/mount',secret)
        self.assertEqual(self.case.private_json_operation.call_args.args[5]['passphrase'],secret.decode())
        self.assertEqual(self.case.steps[-1]['id'],'create-stderr-empty')
        self.assertEqual(self.frontend.next_action,1)
        self.complete_until('open-write-installed-source-match')
        self.frontend.command('open-write','/owned/image','/protected/mount',secret)
        self.assertEqual(self.frontend.next_action,2)

    def test_missing_native_assertions_changed_paths_and_out_of_order_actions_cannot_dispatch(self):
        self.admit();secret=b'Private-Frontend-Secret'
        self.frontend.command('create','/owned/image','/protected/mount',secret)
        with self.assertRaises(ValueError):self.frontend.command('open-write','/owned/image','/protected/mount',secret)
        self.complete_until('open-write-installed-source-match')
        with self.assertRaises(ValueError):self.frontend.command('open-write','/foreign/image','/protected/mount',secret)
        with self.assertRaises(ValueError):self.frontend.command('close-write','/owned/image','/protected/mount')
        self.assertEqual(self.case.private_json_operation.call_count,1)

    def test_capability_mismatch_stops_before_credential_submission(self):
        self.complete_until('capabilities-completed')
        path=Path(self.case.operation.return_value['log']);value=json.loads(path.read_text());value['protocol_version']=2
        path.write_text(json.dumps(value))
        with self.assertRaises(AssertionError):self.frontend.capabilities()
        self.assertFalse(self.frontend.admitted);self.case.private_json_operation.assert_not_called()

    def test_changed_recipe_wrong_identity_and_retained_case_refuse_commands(self):
        self.admit();self.case.retained.append({'pid':1234})
        with self.assertRaises(ValueError):self.frontend.command('create','/owned/image','/protected/mount',b'Private-Frontend-Secret')
        self.case.private_json_operation.assert_not_called()
        self.case.recipe['parameters']['profile']['backend']='foreign'
        with self.assertRaises(ValueError):HelperStorageFrontend(self.case,SimpleNamespace(),self.identity,{}, {})

    def test_changed_installed_artifact_stops_before_any_credential_submission(self):
        self.admit();self.source.return_value={'bytes_match':False,'admin_owned':True}
        with self.assertRaises(AssertionError):
            self.frontend.command('create','/owned/image','/protected/mount',b'Private-Frontend-Secret')
        self.case.private_json_operation.assert_not_called()

    def test_foreign_login_identity_cannot_reuse_the_case(self):
        foreign=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid()+1)
        calls=self.admission.call_count
        with self.assertRaises(ValueError):HelperStorageFrontend(self.case,SimpleNamespace(),foreign,{}, {})
        self.assertEqual(self.admission.call_count,calls)

    def test_failed_payload_cleanup_is_one_original_credential_free_helper_close(self):
        self.admit()
        for action in ('create','open-write'):
            self.complete_until(action+'-installed-source-match')
            self.frontend.command(action,'/owned/image','/protected/mount',b'Private-Frontend-Secret')
        self.case.status='FAIL';original=list(self.case.steps)
        self.case.cleanup_private_json_operation=Mock(return_value={'exit':0})
        with patch('lurker_lab.suites.storage_cleanup.installed_package_unchanged',return_value={'bytes_match':True,'admin_owned':True}):
            self.frontend.cleanup_close('write')
            with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        request=self.case.cleanup_private_json_operation.call_args.args[5]
        self.assertEqual(request,{'action':'unmount','privilege_mode':'privileged','target':'/protected/mount',
                                  'tag':None,'volume_type':'auto'})
        self.assertEqual(self.case.steps,original)

    def test_retained_helper_or_previously_dispatched_close_cannot_be_replayed(self):
        self.admit();self.frontend.binding=('/owned/image','/protected/mount');self.frontend.next_action=2
        self.case.cleanup_private_json_operation=Mock();self.frontend.last_dispatched='close-write'
        with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        self.frontend.last_dispatched='open-write';self.case.retained.append({'pid':1234})
        with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        self.case.cleanup_private_json_operation.assert_not_called()
