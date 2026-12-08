"""Opt-in E07 controls with real native crypto and an inert installed CLI boundary."""

from dataclasses import replace
import json
import os
from pathlib import Path
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import package_tools
import test_cms_recipients as controls


NATIVE_CRYPTO = r'''
def crypt(data,secret,mode,action):
 import hashlib,os,pathlib,subprocess
 os.environ['OPENSSL_CONF']='/dev/null'
 for name in ('OPENSSL_MODULES','LD_PRELOAD','LD_LIBRARY_PATH','DYLD_LIBRARY_PATH'):os.environ.pop(name,None)
 for path,expected in ((NATIVE_OPENSSL,NATIVE_SHA),(LIBRARY['path'],LIBRARY['sha256'])):
  with open(path,'rb') as incoming:
   if hashlib.file_digest(incoming,'sha256').hexdigest()!=expected:raise SystemExit(126)
 if action=='encrypt':
  args=['cms','-encrypt','-binary','-aes-256-gcm','-stream','-in',str(source),'-outform','DER',*map(str,certificates)]
 else:
  args=['cms','-decrypt','-binary','-inform','DER','-in',str(source),'-inkey',str(key),'-recip',str(certificate)]
 result=subprocess.run([NATIVE_OPENSSL,*args],capture_output=True)
 if result.returncode:raise SystemExit(2)
 return result.stdout
'''


@unittest.skipUnless(os.environ.get('LURKER_LAB_CMS_KEM_TOOLS'), 'native CMS KEM tools were not explicitly assigned')
class NativeCMSRecipientControls(unittest.TestCase):
    def setUp(self):
        self.control = controls.CMSRecipientCaseTests()
        self.control.setUp()
        self.addCleanup(self.control.doCleanups)
        tools = json.loads(Path(os.environ['LURKER_LAB_CMS_KEM_TOOLS']).read_text())
        self.assertEqual(set(tools), {'openssl', 'library'})
        self.assertTrue(Path(tools['openssl']).is_absolute() and os.access(tools['openssl'], os.X_OK))
        archive = self.control.fixture.root / 'native-tools.zip'
        package_tools(archive)
        library = {name: tools['library'][name] for name in ('path', 'sha256', 'version')}
        provider = {'executable': tools['openssl'], 'library': library}
        self.control.inputs = replace(self.control.inputs, tools=self.control.inputs.tools | {'openssl': tools['openssl']},
                                      tools_archive=archive, tools_sha256=sha256_file(archive), native_providers={'file.cms-shared': provider})
        code = ('NATIVE_OPENSSL=' + repr(tools['openssl']) + '\nNATIVE_SHA=' + repr(sha256_file(tools['openssl']))
                + '\nLIBRARY=' + repr(library) + '\n' + NATIVE_CRYPTO
                + controls.CLI.replace('secret=key.read_bytes();print(secret.hex(),flush=True)', "secret=b''"))
        self.control.binary = self.control.fixture.executable('lurker-native-control', code)

    def verify(self, host):
        result = self.control.execute(host)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'),
                         result['steps'][-1]['id'] if result['steps'] else 'no-executed-assertion')

    def test_native_two_kem_recipients_and_four_independent_restorations(self):
        self.verify('debian')

    def test_native_happy_only_mac_policy_on_this_vm(self):
        self.verify('macos')
