"""Opt-in native KEM format controls. No Lurker product artifact is used."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from lurker_lab.common.records import atomic_bytes, sha256_file
from lurker_lab.suites.file_crypto.cms_metadata import AES256_GCM, AES256_WRAP, HKDF_SHA256, ML_KEM_768, ML_KEM_1024, envelope_profile


@unittest.skipUnless(os.environ.get('LURKER_LAB_CMS_KEM_TOOLS'), 'native CMS KEM tools were not explicitly assigned')
class NativeCMSKEMMetadataTests(unittest.TestCase):
    def setUp(self):
        tools = json.loads(Path(os.environ['LURKER_LAB_CMS_KEM_TOOLS']).read_text())
        self.assertEqual(set(tools), {'openssl', 'library'})
        self.openssl, self.library = tools['openssl'], tools['library']
        self.assertNotEqual(os.geteuid(), 0)
        self.assertTrue(Path(self.openssl).is_absolute() and os.access(self.openssl, os.X_OK))
        self.tool_sha256 = sha256_file(self.openssl)
        self.temporary = tempfile.TemporaryDirectory(prefix='ll-cms-kem-format-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = os.environ | {'HOME': str(self.root), 'TMPDIR': str(self.root), 'OPENSSL_CONF': '/dev/null'}
        for name in ('OPENSSL_MODULES', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_LIBRARY_PATH'):
            self.environment.pop(name, None)
        version = self.native('version', ['version']).stdout.decode().split()
        self.assertEqual(version[:2], ['OpenSSL', self.library['version']])
        self.payload = b'Public CMS KEM format control.\n' * 20
        atomic_bytes(self.root / 'input', self.payload)
        # Child creation modes are controlled by this case-owned launcher, not host configuration.
        self.native('authority', ['req', '-new', '-x509', '-newkey', 'ML-DSA-65', '-noenc', '-subj', '/CN=CMS tool control CA',
                                  '-days', '1', '-keyout', 'ca.key', '-out', 'ca.crt'])
        atomic_bytes(self.root / 'extensions', b'[recipient]\nsubjectKeyIdentifier=hash\nkeyUsage=keyEncipherment\n')
        for serial, size in enumerate((768, 1024), 1):
            prefix = str(size)
            self.native(prefix + '-key', ['genpkey', '-algorithm', 'ML-KEM-' + prefix, '-out', prefix + '.key'])
            self.native(prefix + '-public', ['pkey', '-in', prefix + '.key', '-pubout', '-out', prefix + '.pub'])
            self.native(prefix + '-certificate', ['x509', '-new', '-force_pubkey', prefix + '.pub', '-subj', '/CN=CMS recipient tool control',
                        '-CA', 'ca.crt', '-CAkey', 'ca.key', '-set_serial', str(serial), '-days', '1', '-extfile', 'extensions',
                        '-extensions', 'recipient', '-out', prefix + '.crt'])
        for name in ('ca.key', '768.key', '1024.key'):
            self.assertEqual((self.root / name).stat().st_mode & 0o077, 0)

    def native(self, label, arguments):
        self.assertEqual(sha256_file(self.openssl), self.tool_sha256)
        self.assertEqual(sha256_file(self.library['path']), self.library['sha256'])
        # The shell only sets the private umask and execs an argument vector. No credential is in argv.
        result = subprocess.run(['/bin/sh', '-c', 'umask 077; exec "$@"', 'cms-native-control', self.openssl, *arguments],
                                cwd=self.root, env=self.environment, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, 'native-' + label + '-exit')
        return result

    def verify(self, identifier, options):
        self.native('encrypt', ['cms', '-encrypt', '-binary', '-aes-256-gcm', '-in', 'input', '-out', 'envelope', '-outform', 'DER',
                                *options, '768.crt', '1024.crt'])
        profile = envelope_profile(self.root / 'envelope')
        self.assertTrue(profile['valid'], profile)
        self.assertEqual((profile['cipher'], profile['nonce_bytes'], profile['tag_bytes'], profile['encrypted_bytes']),
                         (AES256_GCM, 12, 16, len(self.payload)))
        recipients = sorted(profile['recipients'], key=lambda item: item['kem_algorithm'])
        self.assertEqual([item['kem_algorithm'] for item in recipients], [ML_KEM_768, ML_KEM_1024])
        self.assertEqual([item['encapsulation_bytes'] for item in recipients], [1088, 1568])
        for item in recipients:
            self.assertEqual((item['kind'], item['identifier_kind'], item['kdf'], item['kek_bytes'], item['wrap_algorithm'], item['wrapped_key_bytes']),
                             ('kem', identifier, HKDF_SHA256, 32, AES256_WRAP, 40))
            self.assertEqual((item['kem_parameters'], item['kdf_parameters'], item['wrap_parameters']), ('absent',) * 3)
            self.assertIsNone(item['ukm_bytes'])
            self.assertGreater(item['identifier_bytes'], 0)
        for size in ('768', '1024'):
            destination = size + '.restored'
            self.native(size + '-decrypt', ['cms', '-decrypt', '-binary', '-inform', 'DER', '-in', 'envelope', '-out', destination,
                                            '-inkey', size + '.key', '-recip', size + '.crt'])
            self.assertEqual((self.root / destination).read_bytes(), self.payload)
            self.assertEqual((self.root / destination).stat().st_mode & 0o077, 0)

    def test_native_two_kem_recipients_and_both_independent_restorations(self):
        self.verify('issuer-and-serial', [])

    def test_native_subject_key_identifier_choice_and_both_restorations(self):
        self.verify('subject-key-identifier', ['-keyid'])
