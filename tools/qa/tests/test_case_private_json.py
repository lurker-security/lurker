"""Synthetic case bindings for private JSON; these do not run an installed product."""

from datetime import timedelta
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.common.commands import utc_now, utc_text


class CasePrivateJsonControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        self.inputs=SimpleNamespace(tools={'python':'/assigned/sdk-python'},tools_archive='/assigned/tools.zip',tools_sha256='1'*64)
        self.request={'action':'mount','passphrase':'Private-Case-Secret-47019'}
        self.command=self.enterContext(patch('lurker_lab.suites.cases.execute_private_json',side_effect=self.native))
        self.native_result={'status':'completed','retained':False,'exit':0,'protocol_valid':True,
                            'process':{'pid':2002,'signature':'child birth','signature_tz':'UTC'},
                            'guardian':{'pid':2001,'signature':'guardian birth','signature_tz':'UTC'},
                            'response':{'ok':True,'response_valid':True}}

    def native(self,argv,cwd,environment,root,limit,deadline,**kwargs):
        root.mkdir();path=root/'observed.log';path.write_bytes(b'Private helper output is withheld.\n')
        return self.native_result|{'argv':argv,'log':str(path),'deadline':deadline,'duration_ms':1}

    def case(self,cleanup='release-owned-storage'):
        recipe={'key':key_for('debian','S04'),'assertions':[assertion('synthetic-only')],
                'timeout_seconds':120,'cleanup':cleanup}
        digest=hashlib.sha256(json_bytes(recipe)).hexdigest()
        planned={'key':recipe['key'],'recipe_sha256':digest,'assertions':['synthetic-only']}
        return Case({'deadline':utc_text(utc_now()+timedelta(seconds=600))},planned,recipe,'2'*64,
                    self.root/'results',self.root/'work')

    def call(self,case,label='mount',cleanup=False,**options):
        method=case.cleanup_private_json_operation if cleanup else case.private_json_operation
        request={'action':'unmount','target':'/owned/mount'} if cleanup else self.request
        return method(label,['/installed/lurker-helper','run'],case.work,{'HOME':str(case.work)},
                      self.inputs,request,timeout_seconds=999,**options)

    def test_private_request_reaches_only_the_private_channel_and_published_facts(self):
        case=self.case();result=self.call(case)
        self.assertEqual(self.command.call_args.kwargs['request'],self.request)
        self.assertEqual(self.command.call_args.args[4],120)
        self.assertEqual(len(case.steps),0)
        self.assertTrue(result['response']['ok'])
        for path in self.root.rglob('*'):
            if path.is_file():self.assertNotIn(self.request['passphrase'].encode(),path.read_bytes())

    def test_retained_original_guardian_and_child_keep_case_cleanup_unknown(self):
        case=self.case();self.native_result.update(status='timeout',retained=True)
        self.call(case)
        self.assertEqual(case.cleanup,'unknown')
        self.assertEqual({v['kind'] for v in case.retained},{'process','private-json-guardian'})
        self.assertEqual({v['pid'] for v in case.retained},{2001,2002})
        with self.assertRaises(ValueError):self.call(case,'second',cleanup=True)
        self.assertEqual(self.command.call_count,1)

    def test_helper_input_context_reaches_normal_and_cleanup_channels_without_becoming_private_body(self):
        case=self.case();context={'synthetic':'forwarded native admission'}
        self.call(case,helper_admission=context)
        self.assertEqual(self.command.call_args.kwargs['helper_admission'],context)
        self.assertEqual(self.command.call_args.kwargs['request'],self.request)
        case.status='FAIL';self.call(case,'close',cleanup=True,helper_admission=context)
        self.assertEqual(self.command.call_args.kwargs['helper_admission'],context)
        self.assertEqual(self.command.call_args.kwargs['request']['action'],'unmount')

    def test_live_native_input_inspector_is_retained_with_original_guardian_and_child(self):
        case=self.case();inspector={'pid':2003,'signature':'inspector UTC birth','signature_tz':'UTC'}
        self.native_result.update(status='protocol-error',retained=True,helper_input_processes=[inspector])
        self.call(case)
        self.assertEqual(case.cleanup,'unknown')
        self.assertEqual({v['kind'] for v in case.retained},{'process','private-json-guardian','native-helper-input'})
        self.assertEqual(next(v for v in case.retained if v['kind']=='native-helper-input')['pid'],2003)
        with self.assertRaises(ValueError):self.call(case,'close',cleanup=True)

    def test_declared_private_cleanup_after_failure_preserves_the_assertion_prefix(self):
        case=self.case();case.status='FAIL';original=list(case.steps)
        self.call(case,'close',cleanup=True)
        self.assertEqual(case.steps,original)
        self.assertEqual(self.command.call_args.args[3],case.work/'cleanup-close')
        self.assertEqual(case.cleanup,'unknown')

    def test_blocked_or_undeclared_cleanup_cannot_dispatch_private_input(self):
        case=self.case(cleanup='none')
        with self.assertRaises(ValueError):self.call(case,'close',cleanup=True)
        case.status='BLOCKED'
        with self.assertRaises(ValueError):self.call(case)
        self.command.assert_not_called()

    def test_cleanup_cannot_create_or_unlock_a_new_resource_after_failure(self):
        case=self.case();case.status='FAIL'
        with self.assertRaises(ValueError):
            case.cleanup_private_json_operation('bad',['/installed/lurker-helper','run'],case.work,{},self.inputs,self.request)
        self.command.assert_not_called()

    def test_open_context_and_original_observer_are_forwarded_and_retained(self):
        case=self.case();opening={'synthetic':'fixed open metadata'}
        observer={'pid':2004,'signature':'original open observer UTC birth','signature_tz':'UTC'}
        self.native_result.update(status='protocol-error',retained=True,helper_open_processes=[observer])
        self.call(case,helper_open=opening)
        self.assertEqual(self.command.call_args.kwargs['helper_open'],opening)
        self.assertEqual(self.command.call_args.kwargs['request'],self.request)
        self.assertEqual(case.cleanup,'unknown')
        self.assertEqual(next(v for v in case.retained if v['kind']=='native-helper-open-observer')['pid'],2004)
        with self.assertRaises(ValueError):self.call(case,'second')
