from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case, CaseFailed
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces.helper_protocol import DECODE_DIAGNOSTIC, INVALID_REQUEST, helper_capabilities
from lurker_lab.suites.interfaces.helper_recipe import helper_smoke_recipe, helper_system
from lurker_lab.suites.interfaces.helper_smoke import helper_response, helper_smoke, private_home_unchanged
from test_schema import plan


class HelperSmokeControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve()
        self.inputs=SimpleNamespace(environment={'PATH':'/usr/bin:/bin'})
        self.error=DECODE_DIAGNOSTIC+'key must be a string at line 1 column 2'
        self.refused={'ok':False,'logs':[{'level':'error','message':self.error}],'error':self.error}
        self.inventory={'valid':True,'schema':1,'mounts':['original'],'devices':['original']}

    def case(self,host='debian'):
        recipe=helper_smoke_recipe(host)
        row={name:recipe[name] for name in ('key','id','host','suite','requires')}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),assertions=[v['id'] for v in recipe['assertions']])
        frozen=plan()
        frozen.update(hosts=[host],plan=[row],created=utc_text(utc_now()),deadline=utc_text(utc_now()+timedelta(minutes=2)))
        root=self.root/uuid.uuid4().hex
        return Case(frozen,row,recipe,'1'*64,root/'results',root/'work')

    def executable(self,host,capabilities=None,response=None,extra='',exit_code=0,raw=None):
        path=self.root/('helper-'+uuid.uuid4().hex)
        value=helper_capabilities(helper_system(host)) if capabilities is None else capabilities
        response=self.refused if response is None else response
        body=('import json,os,pathlib,sys\n'+extra+'\n'
              "if sys.argv[1]=='capabilities':\n print("+repr(raw if raw is not None else json.dumps(value))+');raise SystemExit('+str(exit_code)+')\n'
              'assert sys.argv[1:]==["run"]\nassert sys.stdin.buffer.read()=='+repr(INVALID_REQUEST)+'\n'
              'print('+repr(json.dumps(response))+')\n')
        path.write_text('#!'+sys.executable+'\n'+body)
        path.chmod(0o755)
        return path

    def execute(self,host='debian',*,after=None,capture=None,source=None,**options):
        case=self.case(host)
        binary=self.executable(host,**options)
        def admitted(current,state):
            current.artifact_sha256='3'*64
            current.check('installed-artifact-match',True)
            current.check('installed-helper-admitted',True)
            return str(binary)
        def inventory(current,inputs,identity,environment,label,**kwargs):
            value=self.inventory if label=='storage-before' or after is None else after
            current.add_evidence(label,value)
            return None,value
        captures=Mock(side_effect=capture or inventory)
        source=source or {'bytes_match':True,'admin_owned':True}
        identity=SimpleNamespace(host_id=host,system=helper_system(host),uid=os.getuid())
        with patch('platform.system',return_value=identity.system), \
             patch('lurker_lab.suites.interfaces.helper_smoke.installed_helper',side_effect=admitted), \
             patch('lurker_lab.suites.interfaces.helper_smoke.capture_storage',captures), \
             patch('lurker_lab.suites.interfaces.helper_smoke.installed_package_unchanged',return_value=source) as recheck:
            result=case.run(lambda current:helper_smoke(current,self.inputs,identity,{}))
        return result,case,captures,recheck

    def test_each_native_profile_runs_both_protocol_commands_and_matches_final_inventory(self):
        for host in ('debian','freebsd','dragonflybsd','netbsd','openbsd','macos'):
            result,case,capture,recheck=self.execute(host)
            self.assertEqual((result['status'],result['cleanup'],len(result['steps'])),('PASS','clean',14))
            self.assertEqual(capture.call_args.kwargs,{'cleanup':True})
            self.assertEqual([call.args[4] for call in capture.call_args_list],['storage-before','storage-after'])
            recheck.assert_called_once_with({})
            self.assertEqual(case.retained,[])

    def test_mac_rejects_an_unrelated_error_for_the_invalid_request(self):
        error='Authorization failed'
        response={'ok':False,'logs':[{'level':'error','message':error}],'error':error}
        result,_,capture,_=self.execute('macos',response=response)
        self.assertEqual((result['status'],result['steps'][-1]['id']),('FAIL','invalid-request-refused'))
        self.assertEqual(capture.call_args.kwargs,{'cleanup':True})
        self.assertEqual(result['cleanup'],'clean')

    def test_wrong_os_capability_cannot_pass_and_still_gets_final_cleanup_observation(self):
        result,_,capture,recheck=self.execute(capabilities=helper_capabilities('FreeBSD'))
        self.assertEqual((result['status'],result['cleanup'],result['steps'][-1]['id']),('FAIL','clean','capabilities-match'))
        self.assertEqual(capture.call_count,2)
        recheck.assert_not_called()

    def test_malformed_duplicate_and_nonzero_success_json_are_predefined_failures(self):
        for options,last in (({'raw':'{}{}'},'capabilities-json'), ({'raw':'x'*65537},'capabilities-json'),
                             ({'raw':'{"protocol_version":3,"protocol_version":1}'},'capabilities-json'),
                             ({'exit_code':9},'capabilities-exit')):
            result,_,capture,_=self.execute(**options)
            self.assertEqual((result['status'],result['steps'][-1]['id']),('FAIL',last))
            self.assertEqual(capture.call_count,2)

    def test_helper_exit_zero_does_not_replace_the_required_error_response(self):
        result,_,capture,_=self.execute(response={'ok':True,'logs':[],'error':None})
        self.assertEqual((result['status'],result['steps'][-1]['id']),('FAIL','invalid-request-refused'))
        self.assertEqual(capture.call_count,2)

    def test_missing_observed_json_becomes_a_failed_protocol_assertion(self):
        checks=[]
        def check(name,value,**kwargs):
            checks.append((name,value))
            if value is False:
                raise CaseFailed(name)
        result={'argv':['/inert/helper','capabilities'],'exit':0,'status':'completed','duration_ms':1,
                'published_log':None,'log':str(self.root/'missing-observed.log')}
        case=SimpleNamespace(work=self.root,retained=[],operation=Mock(return_value=result),check=check)
        with self.assertRaisesRegex(CaseFailed,'capabilities-json'):
            helper_response(case,'/inert/helper','capabilities','capabilities',{})
        self.assertEqual(checks[-1],('capabilities-json',False))

    def test_reduced_mac_policy_refuses_before_installation_or_inventory(self):
        recipe=helper_smoke_recipe('macos')
        recipe['parameters']['invalid_request_policy']='excluded-physical-mac'
        case=SimpleNamespace(recipe=recipe,planned={'key':recipe['key']})
        identity=SimpleNamespace(host_id='macos',system='Darwin',uid=os.getuid())
        with patch('platform.system',return_value='Darwin'), patch('lurker_lab.suites.interfaces.helper_smoke.installed_helper') as admission:
            with self.assertRaisesRegex(ValueError,'assigned login-user native recipe'):
                helper_smoke(case,None,identity,{})
        admission.assert_not_called()

    def test_missing_initial_inventory_blocks_before_any_product_command(self):
        def capture(case,*args,**kwargs):
            case.add_evidence('storage-before',{'valid':False})
            return None,{'valid':False,'error':'missing native inventory'}
        result,case,captures,_=self.execute(capture=capture)
        self.assertEqual((result['status'],result['reason']),('BLOCKED','setup'))
        self.assertEqual(len(result['steps']),2)
        self.assertFalse((case.work/'capabilities').exists())
        captures.assert_called_once()

    def test_new_native_resource_fails_and_retains_original_case_ownership(self):
        result,case,_,_=self.execute(after=self.inventory|{'devices':['original','new']})
        self.assertEqual((result['status'],result['cleanup'],result['steps'][-1]['id']),('FAIL','retained','storage-unchanged'))
        self.assertEqual(case.retained[0]['kind'],'helper-smoke-inventory')

    def test_lost_final_inventory_cannot_replace_an_earlier_protocol_failure(self):
        result,case,_,_=self.execute(capabilities={},after={'valid':False})
        self.assertEqual((result['status'],result['cleanup'],result['steps'][-1]['id']),('FAIL','retained','capabilities-match'))
        self.assertTrue(case.retained)

    def test_changed_private_home_is_preserved_and_blocks_clean_release(self):
        result,case,_,_=self.execute(extra="pathlib.Path(os.environ['HOME'],'unexpected').write_text('inert fixture')")
        self.assertEqual((result['status'],result['cleanup'],result['steps'][-1]['id']),('FAIL','retained','private-home-unchanged'))
        self.assertTrue((case.work/'home/unexpected').exists())

    def test_changed_installed_bytes_fail_and_native_inventory_is_still_checked(self):
        result,_,capture,_=self.execute(source={'bytes_match':False,'admin_owned':True})
        self.assertEqual((result['status'],result['cleanup'],result['steps'][-1]['id']),('FAIL','clean','installed-source-unchanged'))
        self.assertEqual(capture.call_count,2)

    def test_retained_original_helper_cannot_trigger_an_after_inventory_or_another_command(self):
        case=self.case()
        identity=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid())
        def admitted(current,_):
            current.artifact_sha256='3'*64
            current.check('installed-artifact-match',True)
            current.check('installed-helper-admitted',True)
            return '/inert/helper'
        def operation(*args,**kwargs):
            case.retained.append({'kind':'process','pid':123,'signature':'original birth','reason':'timeout'})
            return {'status':'timeout','argv':['/inert/helper','capabilities'],'exit':None,'duration_ms':30000,'published_log':None}
        with patch('platform.system',return_value='Linux'), patch('lurker_lab.suites.interfaces.helper_smoke.installed_helper',side_effect=admitted), \
             patch('lurker_lab.suites.interfaces.helper_smoke.capture_storage',return_value=(None,self.inventory)) as capture, \
             patch.object(case,'operation',side_effect=operation) as command:
            result=case.run(lambda current:helper_smoke(current,self.inputs,identity,{}))
        self.assertEqual((result['status'],result['reason'],result['cleanup']),('FAIL','timeout','unknown'))
        capture.assert_called_once()
        command.assert_called_once()
        self.assertEqual(case.retained[0]['pid'],123)

    def test_private_directory_replacement_or_link_is_not_an_unchanged_empty_home(self):
        home=self.root/'private-home'
        home.mkdir(mode=0o700)
        info=home.lstat()
        original={'HOME':(info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode)}
        environment={'HOME':str(home)}
        self.assertTrue(private_home_unchanged(environment,original))
        old=self.root/'original-home'
        home.rename(old)
        home.symlink_to(old,target_is_directory=True)
        self.assertFalse(private_home_unchanged(environment,original))
