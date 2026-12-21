"""Native option-policy controls; synthetic admission is not product qualification."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_cryptsetup_policy import (administrator_create_policy_source,cryptsetup_create_policy,
                                                     observe_cli_create_invocation)


class CryptsetupOptionPolicyControls(unittest.TestCase):
    def setUp(self):
        self.stage='/owned/.lurker-vault-X23Abc/container'
        self.arguments=[b'/usr/sbin/cryptsetup',b'-v',b'--type',b'luks2',b'-c',b'aes-xts-plain64',b'-s',b'512',
                        b'--pbkdf',b'argon2id',b'--pbkdf-memory',b'1048576',b'-i',b'5000',b'--use-urandom',
                        b'--batch-mode',b'--verify-passphrase',b'luksFormat',self.stage.encode()]

    def test_default_format_and_verify_publish_only_the_frozen_policy_fields(self):
        for phase in ('format','verify'):
            value=cryptsetup_create_policy(self.arguments,self.stage,phase)
            self.assertEqual((value['memory_limit_kib'],value['calibration_target_ms'],value['random_source_option']),(1048576,5000,'urandom'))
            self.assertTrue(value['interactive_verification']);self.assertNotIn(self.stage,json.dumps(value))

    def test_changed_kdf_calibration_random_source_key_bits_or_secret_transport_refuse(self):
        for old,new in ((b'argon2id',b'pbkdf2'),(b'1048576',b'262144'),(b'5000',b'1000'),
                        (b'--use-urandom',b'--use-random'),(b'512',b'256')):
            changed=[new if arg==old else arg for arg in self.arguments]
            with self.assertRaises(ValueError):cryptsetup_create_policy(changed,self.stage,'format')
        for arguments in (self.arguments+[b'--key-file',b'-'],self.arguments[:-1]+[b'/foreign/source'],
                          [b'/untrusted/cryptsetup',*self.arguments[1:]],self.arguments[:-1]+[b'private\0value']):
            with self.assertRaises(ValueError):cryptsetup_create_policy(arguments,self.stage,'format')

    def test_ufs1_requires_the_explicit_native_sector_geometry(self):
        valid = self.arguments + [b"--sector-size", b"512"]
        for phase in ("format", "verify"):
            self.assertEqual(cryptsetup_create_policy(valid, self.stage, phase, sector_bytes=512)["sector_bytes"], 512)
        for changed in (self.arguments, valid[:-1] + [b"4096"], valid + [b"--sector-size", b"512"]):
            with self.assertRaisesRegex(ValueError, "native .* options"):
                cryptsetup_create_policy(changed, self.stage, "format", sector_bytes=512)
        with self.assertRaises(ValueError):
            cryptsetup_create_policy(valid, self.stage, "format")

    def test_initialization_accepts_only_writable_interactive_open_of_the_original_stage(self):
        arguments=[b'/usr/bin/cryptsetup',b'open',b'--type',b'luks2',b'--disable-external-tokens',self.stage.encode(),b'lurker_image_123']
        value=cryptsetup_create_policy(arguments,self.stage,'initialize')
        self.assertEqual((value['readonly'],value['credential_transport']),(False,'native-tty'))
        for changed in (arguments+[b'--readonly'],arguments[:4]+[b'/foreign/source',arguments[-1]],
                        arguments[:-1]+[b'foreign_mapper'],arguments+[b'--key-file',b'-']):
            with self.assertRaises(ValueError):cryptsetup_create_policy(changed,self.stage,'initialize')

    def test_equivalent_option_order_and_documented_aliases_preserve_the_same_policy(self):
        changed=[self.arguments[0],b'luksFormat',self.stage.encode(),b'--iter-time',b'5000',b'--key-size',b'512',
                 b'--cipher',b'aes-xts-plain64',b'--type',b'luks2',b'--pbkdf',b'argon2id',b'--pbkdf-memory',b'1048576',
                 b'--verify-passphrase',b'--use-urandom',b'-v',b'--batch-mode']
        self.assertEqual(cryptsetup_create_policy(changed,self.stage,'format'),cryptsetup_create_policy(self.arguments,self.stage,'format'))

    def test_duplicate_or_conflicting_options_never_supply_a_unique_observed_policy(self):
        for extra in ([b'--iter-time',b'5000'],[b'--cipher',b'twofish-xts-plain64'],[b'--use-urandom'],[b'--pbkdf-memory']):
            with self.assertRaises(ValueError):cryptsetup_create_policy(self.arguments+extra,self.stage,'format')

    def test_explicit_profiles_preserve_the_exact_required_format_options(self):
        switches = [b'-v', b'--use-urandom', b'--batch-mode', b'--verify-passphrase']
        for backend, cipher, version, options in (
                ('luks1', 'serpent', b'luks1', [b'--pbkdf', b'pbkdf2', b'--hash', b'sha512', b'-i', b'10000']),
                ('luks', 'serpent', b'luks2', [b'--pbkdf', b'argon2id', b'--pbkdf-memory', b'2097152',
                                             b'--pbkdf-parallel', b'4', b'-i', b'10000']),
                ('luks', 'twofish', b'luks2', [b'--pbkdf', b'argon2id', b'--pbkdf-memory', b'1048576',
                                             b'--pbkdf-parallel', b'4', b'-i', b'5000', b'--sector-size', b'4096'])):
            profile = {'backend': backend, 'cipher': cipher}
            argv = [self.arguments[0], *switches, b'--type', version, b'-c', (cipher + '-xts-plain64').encode(),
                    b'-s', b'512', *options, b'luksFormat', self.stage.encode()]
            self.assertEqual(cryptsetup_create_policy(argv, self.stage, 'format', profile=profile)['type'], version.decode())
            with self.assertRaises(ValueError):
                cryptsetup_create_policy(argv, self.stage, 'format', profile=profile | {'cipher': 'aes'})
            with self.assertRaises(ValueError):
                cryptsetup_create_policy(argv, self.stage, 'format', profile=profile, sector_bytes=512)

    def test_initialize_performance_flags_are_exactly_the_luks2_twofish_flags(self):
        profile = {'backend': 'luks', 'cipher': 'twofish'}
        argv = [self.arguments[0], b'open', b'--type', b'luks2', b'--disable-external-tokens', b'--perf-no_read_workqueue',
                b'--perf-no_write_workqueue', b'--perf-submit_from_crypt_cpus', self.stage.encode(), b'lurker_image']
        self.assertTrue(cryptsetup_create_policy(argv, self.stage, 'initialize', profile=profile)['twofish_performance_flags'])
        for command, selected in ((argv[:5] + argv[6:], profile), (argv, profile | {'backend': 'luks1'})):
            with self.assertRaises(ValueError):
                cryptsetup_create_policy(command, self.stage, 'initialize', profile=selected)


class InstalledCreateSelectionControls(unittest.TestCase):
    def setUp(self):
        module='lurker_lab.suites.linux.linux_cryptsetup_policy.'
        self.owner={'uid':1000,'boot':'original'};self.client={'pid':73,'ppid':72,'uids':[1000]*4,'boot':'original','namespaces':{}}
        self.crypto={'pid':74,'uids':[1000]*4,'boot':'original'}
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','stage':'/owned/.lurker-vault-X23Abc/container',
                      'source':{'inode':17},'client':self.client,'cli_sha256':'b'*64,'phase':'format','watcher':None,'previous_format':None}
        self.enterContext(patch(module+'guard_owner',return_value=self.owner))
        self.enterContext(patch(module+'native_cryptsetup_tool',return_value={'path':'/usr/sbin/cryptsetup','sha256':'a'*64}))
        self.enterContext(patch(module+'trusted_process_executable',side_effect=lambda pid,path,sha:{'path':path,'sha256':sha}))
        self.enterContext(patch('pathlib.Path.iterdir',side_effect=lambda:iter([Path('/proc/74')])))
        self.enterContext(patch('os.readlink',return_value='/usr/sbin/cryptsetup'))
        self.enterContext(patch(module+'linux_process_identity',return_value=self.crypto))
        self.ancestry=self.enterContext(patch(module+'linux_original_ancestry',return_value=[self.crypto,self.client]))
        self.invocation=self.enterContext(patch(module+'linux_cryptsetup_invocation',return_value={'invocation_policy_proven':True}))

    def test_native_policy_requires_unique_installed_cli_descendant_and_original_stage(self):
        value=observe_cli_create_invocation(self.request)
        self.assertTrue(value['invocation_policy_proven'])
        self.assertEqual(value['client_executable']['path'],'/usr/lib/lurker/bin/lurker')
        self.invocation.assert_called_once_with(self.client,self.crypto,self.request['stage'],self.request['source'],'format',
                                                owner=self.owner,prompt=None,allow_confirmed_reboot=False)

    def test_different_ancestry_or_options_cannot_supply_native_policy(self):
        self.ancestry.side_effect=ValueError('foreign original parent')
        with self.assertRaises(ValueError):observe_cli_create_invocation(self.request)
        self.invocation.assert_not_called();self.ancestry.side_effect=None
        self.invocation.side_effect=ValueError('different native options')
        with self.assertRaises(ValueError):observe_cli_create_invocation(self.request)

    def test_foreign_stage_or_caller_and_arbitrary_selectors_refuse_before_native_invocation(self):
        for changed in (self.request|{'stage':'/owned/.image.lurker-tmp-74-1-0'},self.request|{'stage':'/owned/.image.lurker-tmp-73-1-1024'},
                        self.request|{'client':self.client|{'uids':[0]*4}},self.request|{'command':'untrusted'},self.request|{'schema':True}):
            with self.assertRaises(ValueError):observe_cli_create_invocation(changed)
        self.invocation.assert_not_called()

    def test_caller_process_handle_must_belong_to_the_original_cli_guardian(self):
        watcher={'process':{'pid':72,'uids':[1000]*4},'fd':8}
        with patch('lurker_lab.suites.linux.linux_cryptsetup_policy.linux_process_pidfd_witness',return_value={'authority':'kernel-pidfd'}) as witness:
            result=observe_cli_create_invocation(self.request|{'watcher':watcher})
            self.assertEqual(result['watcher'],{'authority':'kernel-pidfd'})
            witness.assert_called_once_with(watcher['process'],8,self.crypto,1000)
            with self.assertRaises(ValueError):observe_cli_create_invocation(self.request|{'watcher':watcher|{'process':{'pid':71,'uids':[1000]*4}}})

    def test_initialization_requires_root_crypto_and_original_format_absence(self):
        previous=self.client|{'pid':71};self.crypto['uids']=[0]*4
        request=self.request|{'phase':'initialize','previous_format':previous}
        with patch('lurker_lab.suites.linux.linux_cryptsetup_policy.linux_original_process_absence',return_value={'original_absent':True}) as absence:
            result=observe_cli_create_invocation(request);self.assertTrue(result['previous_format_absence']['original_absent'])
            absence.assert_called_once_with(previous)
            absence.return_value={'original_absent':False}
            with self.assertRaises(ValueError):observe_cli_create_invocation(request)

    def test_phase_cannot_switch_native_credential_roles_or_accept_an_unrelated_previous_process(self):
        self.crypto['uids']=[0]*4
        with self.assertRaises(ValueError):observe_cli_create_invocation(self.request)
        with self.assertRaises(ValueError):observe_cli_create_invocation(self.request|{'previous_format':self.client})
        with self.assertRaises(ValueError):observe_cli_create_invocation(self.request|{'phase':'initialize'})


class FrozenCreatePolicyControls(unittest.TestCase):
    def test_frozen_observer_refuses_bad_input_without_sdk_import_or_mutation(self):
        source=administrator_create_policy_source();compile(source,'<create-policy>','exec');self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','os.kill','os.fork','LOOP_CONFIGURE'):
            self.assertNotIn(forbidden,source)
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',cwd=directory,capture_output=True)
            self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'native create policy refused'))
            self.assertEqual(result.stderr,b'');self.assertEqual(list(Path(directory).iterdir()),[])
