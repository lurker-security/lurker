"""E11 receipt controls with explicit inert installation, runtime, and root boundaries."""

from contextlib import ExitStack
import copy
from dataclasses import replace
import hashlib
import json
import os
import platform
import pwd
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.file_crypto.file_dependencies import file_dependencies
from lurker_lab.suites.file_crypto.file_dependencies_recipe import FILE_DEPENDENCY_FACTS, file_dependencies_recipe
from lurker_lab.suites.file_crypto.file_discovery import discovery_candidates
from lurker_lab.suites.file_crypto.isolation_root import ROOT_BASE
import test_workspace as fixtures


class DependencyControl:
    def __init__(self, testcase, missing='gnupg', host='debian'):
        self.testcase, self.missing = testcase, missing
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        testcase.addCleanup(self.fixture.doCleanups)
        self.payload = self.fixture.root/'public.pdf'
        self.payload.write_bytes(b'Explicit inert E11 public fixture.\n'*20)
        self.expected = {'name':'public.pdf','url':'https://invalid.example/public.pdf','bytes':self.payload.stat().st_size,'sha256':sha256_file(self.payload)}
        def configure(recipe):
            recipe.clear()
            recipe.update(file_dependencies_recipe(host,missing))
            recipe['parameters']['input'] = self.expected
        self.case = self.fixture.case('E01',configure,host=host)
        retained = 'openssl' if missing=='gnupg' else 'gpg'
        self.inputs = replace(self.fixture.inputs,tools={'python':sys.executable,retained:'/selected/'+retained},native_providers={})
        uid = os.getuid()
        self.identity = SimpleNamespace(system='Darwin' if host=='macos' else platform.system(),uid=uid,host_id=host,sudo='/native/sudo')
        self.lock = {'uid':uid,'host_id':host,'token':'b'*32}
        self.binary = '/usr/lib/lurker/bin/lurker'
        self.state = {'installed':{'path':self.binary,'sha256':'3'*64,'files':{self.binary.lstrip('/'):{'sha256':'a'*64,'executable':True}}}}
        backend = '/usr/bin/openssl' if missing=='gnupg' else '/usr/bin/gpg'
        self.spec = {'schema':3,'system':self.identity.system,'entry':self.binary,'missing':missing,'search_path':'/usr/bin:/bin',
            'io_profile':'file','public_input':{'inert':'public'},'files':[
                {'path':self.binary,'sha256':'a'*64,'identity':{'bytes':400}}, {'path':backend,'sha256':'c'*64,'identity':{'bytes':200}}]}
        self.root = None
        self.modify_prepare = self.modify_result = lambda value:None
        self.clean = True
        self.post = {'bytes_match':True,'admin_owned':True}

    def installed(self,case,state):
        case.artifact_sha256 = '3'*64
        case.add_evidence('inert-boundaries',{'scope':'suite adapter only','installed':'inert','runtime':'inert','root':'inert'})
        case.check('installed-artifact-match',True)
        return self.binary

    def transaction(self,case,inputs,identity,state,lock,python):
        control = self
        class Root:
            transaction = 'd'*32
            resource = {'path':ROOT_BASE+'/'+'d'*32}
            cleanup_called = executed = False
            def prepare(self,specification):
                self.spec_sha = hashlib.sha256(json.dumps(specification,sort_keys=True).encode()).hexdigest()
                public = dict(bytes=control.expected['bytes'],sha256=control.expected['sha256'],uid=identity.uid,mode=0o600)
                def discovery(backend,present):
                    return {'backend':backend,'search_path':specification['search_path'],
                        'candidates':discovery_candidates(backend,specification['search_path']),'present':present,'absent':not present}
                retained = 'openssl' if control.missing=='gnupg' else 'gnupg'
                self.prepared = {'state':'prepared-unstarted','root':self.resource['path']+'/root','specification_sha256':self.spec_sha,
                    'public_input':public,'tree':[{'device':1,'inode':2}], 'copies':[
                        {'path':control.binary,'sha256':'a'*64,'bytes':400,'uid':0,'mode':0o755}],
                    'missing':discovery(control.missing,[]),'present':discovery(retained,[control.spec['files'][1]['path']])}
                control.modify_prepare(self.prepared)
                return {},self.prepared,True
            def execute(self):
                self.executed = True
                owner = {'pid':100,'signature':'inert original supervisor','signature_tz':'UTC'}
                result = {'schema':1,'state':'file-case-terminal','transaction':self.transaction,'lock':lock,
                          'supervisor':owner,'specification_sha256':self.spec_sha,'commands':{},'facts':dict.fromkeys(FILE_DEPENDENCY_FACTS,True)}
                for index,name in enumerate(('backend-version','missing-backend','age-encrypt','age-decrypt')):
                    pid,exit_value = 200+index,7 if name=='missing-backend' else 0
                    diagnostics = {'backend-version':True} if name=='backend-version' else {'dependency':True} if name=='missing-backend' else {}
                    result['commands'][name] = {'command':name,'transaction':self.transaction,'lock':lock,'supervisor':owner,
                        'process':{'pid':pid,'signature':'inert child birth','signature_tz':'UTC'},
                        'preexec':{'schema':1,'pid':pid,'uid':identity.uid,'gid':pwd.getpwuid(identity.uid).pw_gid,'groups':[],
                            'supplementary_groups':[],'administrator_removed':True,'exec_descriptors':[0,1,2],
                            'terminal':True,'cwd':'/work','root':{'device':1,'inode':2}},
                        'observation':{'schema':1,'pid':pid,'exit':exit_value,'protocol_valid':True,'protocol_error':None,'retained':False,
                            'output_policy':'withhold','prompts':(0,2,2,1)[index],'diagnostics':diagnostics},
                        'terminal':{'schema':1,'pid':pid,'exit':exit_value,'retained':False}}
                control.modify_result(result)
                return {},result,True
            def cleanup(self):
                self.cleanup_called = True
                case.cleanup = 'clean' if control.clean else 'unknown'
                if not control.clean:
                    case.retained.append({'kind':'file-isolation-root','transaction':self.transaction,'reason':'ownership'})
                case.add_evidence('inert-root-cleanup',{'clean':control.clean})
                return {'clean':control.clean}
        self.root = Root()
        return self.root

    def execute(self):
        module = 'lurker_lab.suites.file_crypto.file_dependencies.'
        with ExitStack() as stack:
            self.installed_call = stack.enter_context(patch(module+'installed_candidate',side_effect=self.installed))
            self.python_call = stack.enter_context(patch(module+'administrator_python',return_value='/protected/os-python'))
            stack.enter_context(patch(module+'public_input_packet',return_value={'inert':'public'}))
            self.freeze_call = stack.enter_context(patch(module+'freeze_file_root',return_value=copy.deepcopy(self.spec)))
            stack.enter_context(patch(module+'FileIsolationTransaction',side_effect=self.transaction))
            stack.enter_context(patch(module+'observe_files',return_value=self.post))
            def run(case):
                file_dependencies(case, self.inputs, self.identity, self.state, self.payload, self.lock)

            return self.case.run(lambda case: execute_child(case, run))


class FileDependencyAdapterControls(unittest.TestCase):
    def failed(self,control,identifier,reason='assertion'):
        result = control.execute()
        self.assertEqual((result['status'],result['reason'],result['steps'][-1]['id']),('FAIL',reason,identifier))
        self.assertTrue(control.root.cleanup_called)
        return result

    def test_both_variants_need_only_the_retained_basic_tool_and_pass_all_assertions(self):
        for missing in ('gnupg','openssl'):
            with self.subTest(missing=missing):
                control = DependencyControl(self,missing)
                result = control.execute()
                self.assertEqual((result['status'],result['cleanup'],len(result['steps'])),('PASS','clean',27))
                self.assertEqual(control.freeze_call.call_args.args[2],'/selected/'+('openssl' if missing=='gnupg' else 'gpg'))
                self.assertTrue(control.root.cleanup_called)

    def test_mac_without_the_retained_tool_blocks_before_installation_or_root_lookup(self):
        control = DependencyControl(self,host='macos')
        control.inputs = replace(control.inputs,tools={})
        control.payload.unlink()
        result = control.execute()
        self.assertEqual((result['status'],result['steps'],result['cleanup']),('BLOCKED',[],'not-needed'))
        self.assertEqual((control.installed_call.call_count,control.python_call.call_count),(0,0))
        self.assertIsNone(control.root)

    def test_missing_retained_tool_blocks_before_installed_artifact_or_root_access(self):
        control = DependencyControl(self)
        control.inputs = replace(control.inputs,tools={'python':sys.executable,'gpg':'/irrelevant/missing-backend'})
        result = control.execute()
        self.assertEqual((result['status'],result['reason']),('BLOCKED','setup'))
        control.installed_call.assert_not_called()
        self.assertIsNone(control.root)

    def test_changed_public_fixture_fails_before_a_root_transaction(self):
        control = DependencyControl(self)
        control.payload.write_bytes(b'changed public bytes')
        result = control.execute()
        self.assertEqual((result['status'],result['steps'][-1]['id']),('FAIL','pinned-input-match'))
        self.assertIsNone(control.root)

    def test_wrong_preparation_digest_or_copied_cli_fails_and_cleans_unstarted_root(self):
        for field,identifier in (('specification_sha256','isolation-prepared'),('copies','copied-cli-match')):
            control = DependencyControl(self)
            def change(prepared):
                if field=='copies':prepared['copies'][0]['sha256']='0'*64
                else:prepared[field]='0'*64
            control.modify_prepare = change
            self.failed(control,identifier)
            self.assertFalse(control.root.executed)

    def test_affected_backend_success_or_missing_diagnostic_fails_its_declared_assertion(self):
        control = DependencyControl(self)
        def success(result):
            result['commands']['missing-backend']['observation']['exit']=0
            result['commands']['missing-backend']['terminal']['exit']=0
        control.modify_result = success
        self.failed(control,'missing-backend-exit')
        control = DependencyControl(self)
        control.modify_result = lambda result:result['commands']['missing-backend']['observation']['diagnostics'].update(dependency=False)
        self.failed(control,'missing-backend-diagnostic')

    def test_forged_child_root_or_an_extra_descriptor_cannot_pass_protocol(self):
        for field,value in (('root',{'device':1,'inode':99}),('exec_descriptors',[0,1,2,3])):
            control = DependencyControl(self)
            control.modify_result = lambda result:result['commands']['backend-version']['preexec'].update({field:value})
            self.failed(control,'backend-version-terminal-protocol')

    def test_late_success_does_not_replace_a_closed_timeout_observation(self):
        control = DependencyControl(self)
        control.modify_result = lambda result:result['commands']['age-encrypt']['observation'].update(
            protocol_valid=False,protocol_error='deadline',retained=True,exit=None)
        self.failed(control,'age-encrypt-terminal-protocol','timeout')

    def test_failed_public_restore_and_changed_installed_source_remain_separate_failures(self):
        control = DependencyControl(self)
        control.modify_result = lambda result:result['facts'].update({'restored-byte-match':False})
        self.failed(control,'restored-byte-match')
        control = DependencyControl(self)
        control.post['bytes_match']=False
        self.failed(control,'installed-source-unchanged')

    def test_unverified_cleanup_retains_ownership_and_fails_the_last_assertion(self):
        control = DependencyControl(self)
        control.clean = False
        result = self.failed(control,'cleanup-complete')
        self.assertEqual(result['cleanup'],'unknown')
        self.assertEqual(control.case.retained[0]['kind'],'file-isolation-root')

    def test_malformed_command_container_or_proof_types_fail_as_protocol_observations(self):
        changes = [lambda result:result.update(commands=['backend-version','missing-backend','age-encrypt','age-decrypt']),
            lambda result:result['commands']['backend-version'].update(observation=[]),
            lambda result:result['commands']['backend-version']['preexec'].update(exec_descriptors=[False,True,2]),
            lambda result:result.update(supervisor={})]
        for change in changes:
            control = DependencyControl(self)
            control.modify_result = change
            self.failed(control,'backend-version-terminal-protocol')

    def test_malformed_diagnostics_fail_their_assertion_without_hiding_terminal_proof(self):
        control = DependencyControl(self)
        control.modify_result = lambda result:result['commands']['backend-version']['observation'].update(diagnostics=[])
        self.failed(control,'backend-version-diagnostic')
