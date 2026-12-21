"""Helper crypto option controls; argument policy does not prove completed storage."""

import inspect
import json
import unittest

from lurker_lab.suites.linux.linux_helper_crypto_policy import cryptsetup_helper_create_policy


class HelperCryptoPolicyControls(unittest.TestCase):
    def setUp(self):
        self.stage='/proc/73/fd/4'
        self.format=[b'/usr/sbin/cryptsetup',b'-v',b'--type',b'luks2',b'-c',b'aes-xts-plain64',b'-s',b'512',
                     b'--pbkdf',b'argon2id',b'--pbkdf-memory',b'1048576',b'-i',b'5000',b'--use-urandom',
                     b'--batch-mode',b'--key-file',b'-',b'--keyfile-size',b'43',b'luksFormat',self.stage.encode()]
        self.initialize=[b'/usr/sbin/cryptsetup',b'open',b'--type',b'luks2',b'--disable-external-tokens',
                         b'--key-file',b'-',b'--keyfile-size',b'43',self.stage.encode(),b'lurker_owned_image']

    def test_provided_helper_credentials_require_stdin_and_no_interactive_confirmation(self):
        value=cryptsetup_helper_create_policy(self.format,self.stage,'format')
        self.assertEqual((value['key_bits'],value['kdf'],value['memory_limit_kib'],value['calibration_target_ms']),
                         (512,'argon2id',1048576,5000))
        self.assertEqual(value['credential_transport'],'stdin-option');self.assertFalse(value['interactive_verification'])
        self.assertEqual(value['random_source_option'],'urandom');self.assertNotIn(self.stage,json.dumps(value))
        self.assertNotIn('format_completion_proven',value)

    def test_changed_profile_random_source_or_positional_keyfile_cannot_match(self):
        for old,new in ((b'43',b'42'),(b'argon2id',b'pbkdf2'),(b'1048576',b'262144'),(b'5000',b'1000'),
                        (b'512',b'256'),(b'aes-xts-plain64',b'twofish-xts-plain64'),(b'--use-urandom',b'--use-random')):
            arguments=[new if value==old else value for value in self.format]
            with self.subTest(option=old),self.assertRaises(ValueError):cryptsetup_helper_create_policy(arguments,self.stage,'format')
        for last in (b'/private/keyfile',b'public-command-secret'):
            with self.assertRaises(ValueError):cryptsetup_helper_create_policy(self.format[:-1]+[last],self.stage,'format')

    def test_cli_interactive_format_and_additional_credential_options_cannot_be_accepted_as_helper_input(self):
        for arguments in (self.format[:-1],self.format+[b'--verify-passphrase'],self.format+[b'--key-file',b'-']):
            with self.assertRaises(ValueError):cryptsetup_helper_create_policy(arguments,self.stage,'format')

    def test_initialization_requires_a_writable_lurker_mapper_and_exact_stdin_option(self):
        value=cryptsetup_helper_create_policy(self.initialize,self.stage,'initialize')
        self.assertFalse(value['readonly']);self.assertTrue(value['mapper_name_valid'])
        self.assertNotIn('lurker_owned_image',json.dumps(value));self.assertNotIn(self.stage,json.dumps(value))
        for flag in (b'--disable-external-tokens', b'--keyfile-size', b'43'):
            with self.assertRaises(ValueError):
                cryptsetup_helper_create_policy([a for a in self.initialize if a != flag], self.stage, 'initialize')
        for extra in ([b'--readonly'],[b'--allow-discards'],[b'--key-file',b'-']):
            with self.assertRaises(ValueError):cryptsetup_helper_create_policy(self.initialize+extra,self.stage,'initialize')
        for changed in (self.initialize[:6]+[b'/private/keyfile']+self.initialize[7:],self.initialize[:-1]+[b'foreign_mapper']):
            with self.assertRaises(ValueError):cryptsetup_helper_create_policy(changed,self.stage,'initialize')

    def test_equivalent_order_and_declared_aliases_keep_the_same_fixed_policy(self):
        changed=[b'cryptsetup',b'luksFormat',self.stage.encode(),b'--key-file',b'-',b'--keyfile-size',b'43',b'--key-size',b'512',b'--cipher',b'aes-xts-plain64',
                 b'--iter-time',b'5000',b'--type',b'luks2',b'--pbkdf',b'argon2id',b'--pbkdf-memory',b'1048576',
                 b'--batch-mode',b'--use-urandom',b'-v']
        self.assertEqual(cryptsetup_helper_create_policy(changed,self.stage,'format'),
                         cryptsetup_helper_create_policy(self.format,self.stage,'format'))
        changed=[b'-d' if value==b'--key-file' else value for value in self.initialize]
        self.assertEqual(cryptsetup_helper_create_policy(changed,self.stage,'initialize'),
                         cryptsetup_helper_create_policy(self.initialize,self.stage,'initialize'))

    def test_duplicate_conflicting_unbounded_or_noncanonical_input_refuses_without_echoing_values(self):
        secret=b'PRIVATE_TEST_VALUE'
        for arguments in (self.format+[b'--cipher',secret],self.format+[b'--use-urandom'],self.format+[b'--type'],
                          self.format+[b'x'*16385],self.format+[b'embedded\0value'],[secret]+self.format[1:]):
            with self.assertRaises(ValueError) as caught:cryptsetup_helper_create_policy(arguments,self.stage,'format')
            self.assertNotIn(secret.decode(),str(caught.exception))
        for stage in ('relative','/owned/../other','/owned//other','/owned/new\nline'):
            with self.assertRaises(ValueError):cryptsetup_helper_create_policy(self.format,stage,'format')
        with self.assertRaises(ValueError):cryptsetup_helper_create_policy(self.format,self.stage,'verify')

    def test_definition_is_self_contained_stdlib_for_the_future_fixed_native_observer(self):
        source=inspect.getsource(cryptsetup_helper_create_policy);namespace={}
        exec(compile(source,'<helper-crypto-options>','exec'),namespace)
        self.assertEqual(namespace['cryptsetup_helper_create_policy'](self.format,self.stage,'format'),
                         cryptsetup_helper_create_policy(self.format,self.stage,'format'))
        self.assertNotIn('lurker_lab',source)
