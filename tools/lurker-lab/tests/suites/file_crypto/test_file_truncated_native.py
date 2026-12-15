"""Opt-in upstream truncation controls; the installed CLI remains an inert fixture."""

from dataclasses import replace
import json
import os
from pathlib import Path
import sys
import unittest

from lurker_lab.common.records import sha256_file
from file_crypto import test_file_truncated as controls


NATIVE_CRYPTO = r'''
def crypt(data,secret,action):
 if backend=='openssl':
  from lurker_lab.suites.file_crypto.cms_reference import NativeCMS
  library=TOOLS['library']
  with NativeCMS(library['path'],library['sha256'],library['version']) as api:
   return api.encrypt(data,'passphrase',secret) if action=='encrypt' else api.decrypt(data,'passphrase',secret)
 with tempfile.TemporaryDirectory(prefix='e10-native-',dir=os.environ['TMPDIR']) as root:
  root=pathlib.Path(root);incoming,outgoing=root/'input',root/'output';incoming.write_bytes(data);incoming.chmod(0o600)
  if backend=='gnupg':
   command=[shutil.which('gpg'),'--no-options','--batch','--no-tty','--no-symkey-cache','--pinentry-mode','loopback','--passphrase-fd','0','--status-fd','1']
   if action=='encrypt':command+=['--compress-algo','none','--set-filename','','--cipher-algo','AES256','--s2k-mode','3','--s2k-digest-algo','SHA512','--s2k-count','65011712','--symmetric']
   else:command+=['--decrypt']
   command+=['--output',str(outgoing),str(incoming)]
   result=subprocess.run(command,input=secret+b'\n',stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   status=b'[GNUPG:] END_ENCRYPTION' if action=='encrypt' else b'[GNUPG:] DECRYPTION_OKAY'
   if status not in result.stdout.splitlines():raise ValueError('native operation lacks authenticated completion status')
  else:
   key=pathlib.Path(os.environ['HOME'])/'native-age-identity'
   public=key.with_name('native-age-recipient')
   if action=='encrypt':
    created=subprocess.run([TOOLS['age-keygen'],'-pq','-o',str(key)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if created.returncode:raise ValueError('native fixture creation failed')
    exported=subprocess.run([TOOLS['age-keygen'],'-y',str(key)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if exported.returncode or not exported.stdout.strip().startswith(b'age1pq1'):raise ValueError('native fixture export failed')
    public.write_bytes(exported.stdout);public.chmod(0o600)
    command=[TOOLS['age'],'-R',str(public),'-o',str(outgoing),str(incoming)]
   else:command=[TOOLS['age'],'-d','-i',str(key),'-o',str(outgoing),str(incoming)]
   result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  if result.returncode:raise ValueError('native truncated input refused')
  return outgoing.read_bytes()
'''


@unittest.skipUnless(os.environ.get('LURKER_LAB_FILE_TOOLS'), 'native file tools were not explicitly assigned')
class NativeFileTruncationControls(unittest.TestCase):
    def setUp(self):
        self.control = controls.TruncatedControl(self)
        self.tools = json.loads(Path(os.environ['LURKER_LAB_FILE_TOOLS']).read_text())
        self.assertEqual(set(self.tools), {'age', 'age-keygen', 'gpg', 'openssl', 'library'})
        for name in ('age', 'age-keygen', 'gpg', 'openssl'):
            self.assertTrue(Path(self.tools[name]).is_absolute() and os.access(self.tools[name], os.X_OK))
        self.original = {name: sha256_file(self.tools[name]) for name in ('age', 'age-keygen', 'gpg', 'openssl')}
        provider = {'executable': self.tools['openssl'], 'library': self.tools['library']}
        self.control.inputs = replace(self.control.inputs,
            tools=self.control.inputs.tools | {name: self.tools[name] for name in ('gpg', 'openssl')},
            native_providers={'file.cms-shared': provider})
        code = controls.CLI.replace(controls.CRYPTO, NATIVE_CRYPTO.replace('TOOLS', repr(self.tools)))
        old = "if backend=='gnupg':subprocess.run([shutil.which('gpg'),'--batch'],check=True,stdout=subprocess.DEVNULL)"
        self.assertIn(old, code)
        code = code.replace(old, "if backend=='gnupg':pass")
        self.control.binary.write_text('#!' + sys.executable + '\nimport sys\nsys.path.insert(0,'
                                       + repr(str(self.control.inputs.tools_archive)) + ')\n' + code)

    def verify(self, backend):
        result = self.control.execute(backend)
        first = result['steps'][-1]['id'] if result['steps'] else 'no-executed-assertion'
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'), first)
        self.assertEqual(self.original, {name: sha256_file(self.tools[name]) for name in self.original})
        # Native age uses a private hybrid identity below the inert CLI boundary.
        # This checks real encrypted truncations, not Lurker's passphrase profile.
        for root in (self.control.case.work, self.control.case.result_root):
            for path in root.rglob('*'):
                if path.is_file():
                    self.assertNotIn(b'AGE-SECRET-KEY-', path.read_bytes(), str(path))

    def test_real_age_hybrid_ciphertext_and_all_three_truncations(self):
        self.verify('age')

    def test_real_gnupg_passphrase_ciphertext_and_all_three_truncations(self):
        self.verify('gnupg')

    def test_real_cms_passphrase_ciphertext_and_all_three_truncations(self):
        self.verify('openssl')

    def test_mac_policy_still_blocks_before_any_native_crypto_operation(self):
        for backend in ('age', 'gnupg', 'openssl'):
            result = self.control.execute(backend, 'macos')
            self.assertEqual((result['status'], result['reason'], result['steps']), ('BLOCKED', 'setup', []))
            self.assertEqual((self.control.credential_calls, self.control.installed_calls), (0, 0))
