"""Installed-request ordering and failure cleanup; fixtures here are script controls."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case,CaseBlocked,CaseFailed
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.linux.linux_device_policy import linux_device_policy
from lurker_lab.suites.linux.linux_device_policy_recipe import linux_device_policy_recipe
from lurker_lab.suites.schema import plan_row


class LinuxDevicePolicyControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)
        self.identity=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid())
        self.inputs=SimpleNamespace(environment={'PATH':'/usr/bin:/bin'})
        self.before={'valid':True,'devices':['original']};self.staged={'valid':True,'devices':['original','owned-loop']}
        self.mutation=None;self.diagnostic=True;self.fixture_calls=[];self.requests=[];self.fixtures=[]
        self.enterContext(patch('platform.system',return_value='Linux'))
        self.loop=self.enterContext(patch('pathlib.Path.is_char_device',return_value=True))
        self.enterContext(patch('lurker_lab.suites.linux.linux_device_policy.capture_storage',side_effect=self.capture))
        self.enterContext(patch('lurker_lab.suites.linux.linux_device_policy.installed_candidate',side_effect=self.admit))
        self.enterContext(patch('lurker_lab.suites.linux.linux_device_policy.installed_package_unchanged',return_value={'bytes_match':True,'admin_owned':True}))
        controls=self
        class Fixture:
            def __init__(self,*args):
                self.claim=None;self.state=None;self.uncertain=False;self.transaction='e'*32;controls.fixtures.append(self)
            def call(self,action,**options):
                controls.fixture_calls.append(action)
                if action=='verify' and controls.mutation=='device' or action=='retire' and controls.mutation=='retire':
                    self.uncertain=True;raise ValueError('fixture verification failed')
                self.claim={'loop':{'loop':'/dev/loop73'}};self.state={'status':'retired' if action=='retire' else 'ready'}
                return {'claim':self.claim,'state':self.state}
        self.enterContext(patch('lurker_lab.suites.linux.linux_device_policy.PolicyDeviceFixture',Fixture))

    def capture(self,case,inputs,identity,environment,label,**options):
        if label in {'storage-before','storage-after-release'}:return None,self.before
        if label=='storage-after-request' and self.mutation=='inventory':return None,{'valid':True,'devices':['foreign']}
        return None,self.staged

    def admit(self,case,state):
        case.check('installed-artifact-match',True);return '/usr/lib/lurker/bin/lurker'

    def make_case(self):
        recipe=linux_device_policy_recipe('debian')
        planned={name:recipe[name] for name in ('key','id','host','suite','requires')}
        planned.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),assertions=[v['id'] for v in recipe['assertions']]);plan_row(planned)
        case=Case({'deadline':utc_text(utc_now()+timedelta(minutes=5))},planned,recipe,'1'*64,self.root/'results',self.root/'work','2'*64)
        case.private_operation=lambda label,argv,cwd,env,inputs,**options:self.request(case,argv,env)
        return case

    def request(self,case,argv,environment):
        self.requests.append(argv)
        self.assertEqual(argv[:9],['/usr/lib/lurker/bin/lurker','create','--unprivileged','--force','--method','veracrypt',
                                   '--cipher','aes','--key-file'])
        self.assertEqual(argv[10:],['/dev/loop73']);key=Path(argv[9])
        self.assertEqual((key.stat().st_mode&0o777,key.stat().st_size),(0o600,32))
        runtime=Path(environment['TMPDIR'])/'lurker-run/userspace';runtime.mkdir(mode=0o700, parents=True)
        (runtime/'operation.lock').touch(mode=0o600)
        if self.mutation=='session':(runtime/'unexpected-session').mkdir(mode=0o700)
        if self.mutation=='key':key.write_bytes(b'changed')
        if self.mutation=='process':case.retained.append({'kind':'process','reason':'timeout'})
        return {'status':'timeout' if self.mutation=='process' else 'completed','protocol_valid':self.mutation!='process',
                'exit':1,'argv':argv,'duration_ms':1,'published_log':'logs/withheld.txt','diagnostics':{'policy':self.diagnostic}}

    def run_case(self, case):
        with patch("lurker_lab.suites.linux.linux_create_policy.userspace_directory",
                   return_value=case.work / "tmp/lurker-run/userspace"):
            return linux_device_policy(case,self.inputs,self.identity,{}, {'token':'fixed-control'})

    def test_forced_owned_device_request_needs_the_exact_diagnostic_and_complete_ordinary_cleanup(self):
        case=self.make_case();self.run_case(case)
        self.assertEqual([v['id'] for v in case.steps],case.planned['assertions'])
        self.assertEqual((case.status,case.cleanup,case.retained),('PASS','clean',[]))
        self.assertEqual(self.fixture_calls,['prepare','verify','verify','retire']);self.assertFalse((case.work/'payload').exists())

    def test_nonzero_exit_without_specific_refusal_fails_but_closes_an_unchanged_owned_fixture(self):
        case=self.make_case();self.diagnostic=False
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'refuse-diagnostic');self.assertEqual(case.status,'FAIL')
        self.assertEqual(case.cleanup,'clean');self.assertEqual(self.fixture_calls,['prepare','verify','retire'])

    def test_changed_device_never_reaches_detach_or_private_file_deletion(self):
        case=self.make_case();self.mutation='device'
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'device-source-unchanged')
        self.assertNotIn('retire',self.fixture_calls);self.assertEqual(case.cleanup,'retained');self.assertTrue((case.work/'payload').is_dir())

    def test_unknown_native_resources_prevent_cleanup_without_replacing_the_failure(self):
        case=self.make_case();self.mutation='inventory'
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'cleanup-complete');self.assertEqual(case.cleanup,'retained')
        self.assertNotIn('retire',self.fixture_calls);self.assertTrue((case.work/'payload').is_dir())

    def test_failed_ordinary_retirement_is_not_retried_or_reported_as_a_pass(self):
        case=self.make_case();self.mutation='retire'
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'cleanup-complete');self.assertEqual(case.status,'FAIL')
        self.assertEqual(self.fixture_calls.count('retire'),1);self.assertTrue(case.retained)

    def test_retained_product_process_prohibits_fixture_cleanup(self):
        case=self.make_case();self.mutation='process'
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.reason,'timeout');self.assertEqual(self.fixture_calls,['prepare'])
        self.assertTrue((case.work/'payload').exists())

    def test_missing_native_loop_control_blocks_before_creating_a_fixture_or_dispatching_lurker(self):
        case=self.make_case();self.loop.return_value=False
        with self.assertRaises(CaseBlocked):self.run_case(case)
        self.assertEqual(self.requests,[]);self.assertEqual(self.fixtures,[])
