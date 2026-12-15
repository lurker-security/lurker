"""Fixed helper admission contexts and original child proofs; native authority is mocked."""

from datetime import timedelta
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.storage.storage_helper_input import LinuxHelperInputAuthority,helper_input_proof_valid,validate_helper_admission


def input_context():
    return {'schema':1,'lock':{'schema':1,'uid':os.getuid(),'host_id':'debian','boot':'11111111-1111-1111-1111-111111111111',
                              'token':'a'*32,'machine':'b'*64,'operation':'synthetic-helper-input'},'helper_sha256':'c'*64}


def input_identities():
    guardian={'schema':1,'system':'Linux','birth_authority':'proc-start-ticks','boot':input_context()['lock']['boot'],
              'pid':os.getpid(),'ppid':os.getppid(),'state':'R','process_group':os.getpgrp(),'session':os.getsid(0),
              'start_ticks':700,'uids':[os.getuid()]*4,'gids':[os.getgid()]*4,
              'namespaces':{name:name+':[1]' for name in ('mnt','pid','net','user')}}
    return guardian,guardian|{'pid':os.getpid()+1,'ppid':os.getpid(),'start_ticks':701}


def input_proof(guardian,child):
    return {'schema':1,'system':'Linux','scope':'installed-helper-input-admission','boot':input_context()['lock']['boot'],
            'guardian':guardian,'child':child,'input_policy':'private-memory-pipe',
            'executable':{'path':'/usr/lib/lurker/bin/lurker-helper','sha256':'c'*64,'device':1,'inode':17,'bytes':1234,
                          'mode':0o100755,'uid':0,'gid':0}}


class HelperInputContextControls(unittest.TestCase):
    def test_context_is_a_frozen_copy_and_has_no_arbitrary_command_or_private_body_fields(self):
        original=input_context();value=validate_helper_admission(original);original['lock']['token']='d'*32
        self.assertEqual(value['lock']['token'],'a'*32)
        for changed in ({'schema':True},{'passphrase':'private'},{'helper_sha256':'bad'},
                        {'lock':value['lock']|{'uid':True}},{'lock':value['lock']|{'host_id':'macos'}},
                        {'lock':value['lock']|{'token':'bad'}},{'lock':value['lock']|{'extra':'arbitrary'}}):
            with self.assertRaises(ValueError):validate_helper_admission(value|changed)

    def test_only_fixed_original_snapshots_and_protected_installed_package_metadata_are_publishable(self):
        guardian,child=input_identities();proof=input_proof(guardian,child);context=input_context()
        self.assertTrue(helper_input_proof_valid(proof,context,guardian,child))
        for changed in ({'schema':True},{'extra':'private'},{'input_policy':'file'},
                        {'child':child|{'start_ticks':999}},{'guardian':guardian|{'pid':child['pid']}},
                        {'executable':proof['executable']|{'sha256':'d'*64}},
                        {'executable':proof['executable']|{'path':'/mutable/helper'}},
                        {'executable':proof['executable']|{'uid':True}},
                        {'executable':proof['executable']|{'mode':0o100777}},
                        {'executable':proof['executable']|{'argv':['private']}}):
            self.assertFalse(helper_input_proof_valid(proof|changed,context,guardian,child))
        for changed in ({'namespaces':{}},{'state':'Z'},{'extra':'private'},{'start_ticks':True}):
            replaced=child|changed
            self.assertFalse(helper_input_proof_valid(proof|{'child':replaced},context,guardian,replaced))


class HelperInputAuthorityControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.guardian,self.child=input_identities();self.proof=input_proof(self.guardian,self.child)
        module='lurker_lab.suites.storage.storage_helper_input.'
        self.enterContext(patch('platform.system',return_value='Linux'))
        self.enterContext(patch(module+'linux_process_identity',return_value=self.guardian|{'state':'S'}))
        self.query=self.enterContext(patch(module+'native_storage_query',return_value=self.proof))
        self.authority=LinuxHelperInputAuthority(input_context(),self.root,utc_text(utc_now()+timedelta(seconds=30)))

    def test_exact_original_child_and_fixed_native_query_are_required_once(self):
        self.assertEqual(self.authority.admit(self.guardian,self.child),self.proof)
        self.assertEqual(self.query.call_args.args[1],{'schema':1,'lock':input_context()['lock'],'guardian':self.guardian,
                                                     'child':self.child,'helper_sha256':'c'*64})
        self.assertEqual(self.query.call_args.args[3],'helper-input')
        self.assertEqual(self.authority.proof,self.proof)
        with self.assertRaises(ValueError):self.authority.admit(self.guardian,self.child)
        self.assertEqual(self.query.call_count,1)

    def test_unavailable_or_foreign_native_admission_never_sets_input_authority(self):
        self.query.return_value=self.proof|{'child':self.child|{'start_ticks':999}}
        with self.assertRaises(ValueError):self.authority.admit(self.guardian,self.child)
        self.assertIsNone(self.authority.proof)
        with self.assertRaises(ValueError):self.authority.admit(self.guardian,self.child)
        self.assertEqual(self.query.call_count,1)

    def test_foreign_direct_child_refuses_before_dispatch(self):
        with self.assertRaises(ValueError):self.authority.admit(self.guardian,self.child|{'ppid':1})
        self.query.assert_not_called()

    def test_original_native_inspector_handles_remain_live_until_natural_completion(self):
        process=Mock(pid=73);process.poll.return_value=None;self.authority.processes.append(process)
        with patch('lurker_lab.suites.storage.storage_helper_input.process_identity',return_value='original UTC birth'):
            self.assertEqual(self.authority.active(),[{'pid':73,'signature':'original UTC birth','signature_tz':'UTC'}])
        self.authority.wait();process.wait.assert_called_once_with()
        process.poll.return_value=0;self.assertEqual(self.authority.active(),[])
