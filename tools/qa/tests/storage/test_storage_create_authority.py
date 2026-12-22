"""Create authority state controls with mocked root and process-handle boundaries."""

from datetime import timedelta
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from lurker_lab.suites.storage.storage_create_authority import LinuxCreatePromptAuthority
from lurker_lab.suites.storage.storage_prompts import linux_prompt_context


class CreateAuthorityControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        uid=os.getuid();self.owner={'uid':uid,'host_id':'debian','boot':'original'}
        self.client={'schema':1,'system':'Linux','birth_authority':'proc-start-ticks','pid':3001,'ppid':os.getpid(),
                     'process_group':3001,'session':3001,'start_ticks':73,'uids':[uid]*4,'gids':[os.getgid()]*4,
                     'boot':'original','namespaces':{},'state':'S'}
        self.source={'device':2049,'inode':17,'mode':0o100600,'uid':uid,'gid':os.getgid(),'links':1,'bytes':536870912}
        self.stage='/owned/.image.lurker-tmp-3001-1-0'
        self.context=linux_prompt_context('debian','create','/owned/image','/protected/mount',self.owner,
                                         lease_tools={'cli_sha256':'a'*64,'helper_sha256':'b'*64})
        self.enterContext(patch('platform.system',return_value='Linux'))
        self.enterContext(patch('lurker_lab.suites.storage.storage_create_authority.linux_process_identity',return_value=self.client))
        self.query=self.enterContext(patch('lurker_lab.suites.storage.storage_create_authority.native_storage_query',side_effect=self.observe))
        test=self
        class Watch:
            def __init__(self,original,expected_uid):
                test.assertEqual(original['uids'],[expected_uid]*4)
                self.original=original;self.watcher=test.client|{'pid':os.getpid(),'ppid':1,'start_ticks':72}
                self.fd=10 if expected_uid else 11;self.bound=False;self.live=True
            def request(self):return {'process':self.watcher,'fd':self.fd}
            def bind(self,witness):
                test.assertEqual(witness,{'schema':1,'authority':'kernel-pidfd','watcher':self.watcher,'fd':self.fd,
                                         'pid':self.original['pid'],'boot':'original','original_start_ticks':self.original['start_ticks']})
                self.bound=True
            def active(self):return [{'pid':self.original['pid'],'authority':'kernel-pidfd'}] if self.live else []
            def wait(self):test.assertFalse(self.live)
        self.watch=self.enterContext(patch('lurker_lab.suites.storage.storage_create_authority.LinuxProcessWatch',side_effect=Watch))
        self.authority=LinuxCreatePromptAuthority(self.context,self.root,utc_text(utc_now()+timedelta(seconds=30)))
        self.change=lambda value:value;self.absence={'format':'absent','initialize':'absent'}

    def absence_value(self,role,original):
        state=self.absence[role]
        return {'schema':1,'pid':original['pid'],'boot':'original','original_start_ticks':original['start_ticks'],
                'state':state,'original_absent':state!='present'}

    def observe(self,authority,request,program,prefix):
        self.assertNotIn('import lurker_lab',program);self.assertNotIn('from lurker_lab',program)
        if prefix=='create-absence':
            return {'schema':1,'system':'Linux','boot':'original',
                    'processes':{role:self.absence_value(role,original) for role,original in request['processes'].items()}}
        phase=request['phase'];initialize=phase=='initialize'
        crypto=self.client|{'pid':4002 if initialize else 4001,'ppid':3001,'start_ticks':75 if initialize else 74,
                            'uids':[0 if initialize else os.getuid()]*4}
        policy=({'policy':'linux-default-aes-cli-create-v1','phase':phase,'type':'luks2','readonly':False,
                 'credential_transport':'native-tty','mapper':'lurker_test'} if initialize else
                {'policy':'linux-default-aes-cli-create-v1','phase':phase,'type':'luks2','cipher':'aes-xts-plain64',
                 'key_bits':512,'kdf':'argon2id','memory_limit_kib':1048576,'calibration_target_ms':5000,
                 'random_source_option':'urandom','interactive_verification':True})
        watcher=request['watcher'];witness=None
        if watcher is not None:
            witness={'schema':1,'authority':'kernel-pidfd','watcher':watcher['process'],'fd':watcher['fd'],
                     'pid':crypto['pid'],'boot':'original','original_start_ticks':crypto['start_ticks']}
        return self.change({'schema':1,'system':'Linux','boot':'original','scope':'native-cryptsetup-invocation',
                            'client':self.client,'crypto':crypto,'ancestry':[crypto,self.client],
                            'executable':{'path':'/usr/sbin/cryptsetup','sha256':'c'*64},'stage':self.stage,'source':self.source,
                            'source_fds':[],'policy':policy,'invocation_policy_proven':True,'format_completion_proven':False,
                            'client_executable':{'path':'/usr/lib/lurker/bin/lurker','sha256':'a'*64},'watcher':witness,
                            'previous_format_absence':self.absence_value('format',request['previous_format']) if initialize else None})

    def prove(self,index):return self.authority.prove_stage(self.stage,self.source,3001,index)
    def submit(self,index):self.prove(index);self.prove(index);self.authority.stage_submitted(index)
    def through_verify(self):self.submit(0);self.submit(1)
    def through_initialize(self):
        self.through_verify();self.authority.watches['format'].live=False;self.submit(2)
        self.authority.watches['initialize'].live=False

    def test_all_three_prompts_keep_original_roles_and_recheck_before_each_input_and_final_absence(self):
        self.through_initialize();value=self.authority.finish()
        self.assertTrue(self.authority.retirement_complete());self.assertEqual(self.query.call_count,9)
        self.assertEqual(self.watch.call_count,2);self.assertTrue(all(v['original_absent'] for v in value['processes'].values()))
        self.assertEqual(self.authority.active(),[]);self.assertEqual(self.authority.retirement_pending(),[]);self.authority.wait()
        requests=[call.args[1] for call in self.query.call_args_list if call.args[3]=='create-proof']
        self.assertTrue(all(request['previous_format'] is None for request in requests if request['phase']!='initialize'))
        self.assertTrue(all(request['previous_format']['pid']==4001 for request in requests if request['phase']=='initialize'))
        with self.assertRaises(ValueError):self.authority.finish()

    def test_prompt_order_source_or_native_policy_change_cannot_admit_input(self):
        with self.assertRaises(ValueError):self.authority.stage_submitted(0)
        with self.assertRaises(ValueError):self.prove(1)
        self.change=lambda value:value|{'policy':value['policy']|{'calibration_target_ms':1000}}
        with self.assertRaises(ValueError):self.prove(0)
        self.watch.assert_not_called()

    def test_changed_original_crypto_birth_is_not_rebound_to_another_process(self):
        self.prove(0);original=self.authority.watches['format']
        def changed(value):
            crypto=value['crypto']|{'start_ticks':99}
            return value|{'crypto':crypto,'ancestry':[crypto,self.client]}
        self.change=changed
        with self.assertRaises(ValueError):self.prove(0)
        self.assertIs(self.authority.watches['format'],original);self.assertEqual(original.original['start_ticks'],74)

    def test_initialization_requires_both_kernel_termination_and_original_format_absence(self):
        self.through_verify();calls=self.query.call_count
        with self.assertRaises(ValueError):self.prove(2)
        self.assertEqual(self.query.call_count,calls)
        self.authority.watches['format'].live=False;self.absence['format']='present'
        with self.assertRaises(ValueError):self.prove(2)
        self.assertNotIn('initialize',self.authority.watches)

    def test_unavailable_witness_keeps_the_first_original_process_handle_without_input_admission(self):
        observe=self.query.side_effect
        def unavailable(authority,request,program,prefix):
            if request.get('watcher') is not None:raise NativeProbeTimeout({'pid':5001})
            return observe(authority,request,program,prefix)
        self.query.side_effect=unavailable
        with self.assertRaises(NativeProbeTimeout):self.prove(0)
        self.assertFalse(self.authority.watches['format'].bound);self.assertIsNone(self.authority.ready)
        self.assertEqual(self.authority.active()[0]['pid'],4001)
        with self.assertRaises(ValueError):self.authority.stage_submitted(0)

    def test_failed_format_requires_two_replies_and_the_original_formatter_exit(self):
        self.submit(0)
        self.assertFalse(self.authority.finish_failed_format())
        self.submit(1)
        watch = self.authority.watches['format']
        watch.live = False
        result = self.absence_value('format', watch.original)
        with patch('lurker_lab.suites.storage.storage_create_authority.linux_original_process_absence',
                   return_value=result) as check:
            self.assertTrue(self.authority.finish_failed_format())
            self.assertFalse(self.authority.finish_failed_format())
            check.assert_called_once_with(watch.original)
        self.assertEqual(self.authority.retirement_pending(), [])
        self.assertEqual(self.authority.retirement['processes'], {'format': result})
        with self.assertRaises(ValueError):
            self.authority.finish()

    def test_live_handle_keeps_a_failed_format(self):
        self.through_verify()
        with patch('lurker_lab.suites.storage.storage_create_authority.linux_original_process_absence') as check:
            self.assertFalse(self.authority.finish_failed_format())
            check.assert_not_called()
        self.assertFalse(self.authority.retirement_complete())

    def test_failed_format_keeps_a_zombie_after_the_process_handle_closes(self):
        self.through_verify()
        watch = self.authority.watches['format']
        watch.live = False
        self.absence['format'] = 'present'
        with patch('lurker_lab.suites.storage.storage_create_authority.linux_original_process_absence',
                   return_value=self.absence_value('format', watch.original)):
            self.assertFalse(self.authority.finish_failed_format())
        self.assertFalse(self.authority.retirement_complete())

    def test_failed_format_proof_cannot_release_an_initializer(self):
        self.through_initialize()
        self.assertFalse(self.authority.finish_failed_format())
        self.assertFalse(self.authority.retirement_complete())

    def test_zombie_retirement_keeps_original_uncertainty_and_cannot_be_retried(self):
        self.through_initialize();self.absence['initialize']='present'
        with self.assertRaises(ValueError):self.authority.finish()
        self.assertFalse(self.authority.retirement_complete());self.assertEqual(len(self.authority.retirement_pending()),2)
        calls=self.query.call_count
        with self.assertRaises(ValueError):self.authority.finish()
        self.assertEqual(self.query.call_count,calls)
