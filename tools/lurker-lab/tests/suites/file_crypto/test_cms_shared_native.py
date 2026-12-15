"""Opt-in native E06 crypto controls; the installed CLI boundary remains inert."""

from dataclasses import replace
import json
import os
from pathlib import Path
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import package_tools
from file_crypto import test_cms_shared as controls


NATIVE_CRYPTO = '''
from lurker_lab.suites.file_crypto.cms_reference import NativeCMS
def crypt(data,secret,mode,action):
 import os
 os.environ['OPENSSL_CONF']='/dev/null'
 for name in ('OPENSSL_MODULES','LD_PRELOAD','LD_LIBRARY_PATH','DYLD_LIBRARY_PATH'):os.environ.pop(name,None)
 with NativeCMS(LIBRARY['path'],LIBRARY['sha256'],LIBRARY['version']) as native:
  return getattr(native,action)(data,mode,secret)
'''


@unittest.skipUnless(os.environ.get('LURKER_LAB_CMS_TOOLS'), 'native CMS tools were not explicitly assigned')
class NativeCMSSharedControls(unittest.TestCase):
    def setUp(self):
        self.control = controls.CMSSharedCaseTests()
        self.control.setUp()
        self.addCleanup(self.control.doCleanups)
        tools = json.loads(Path(os.environ['LURKER_LAB_CMS_TOOLS']).read_text())
        self.assertEqual(set(tools), {'openssl', 'library'})
        self.assertTrue(Path(tools['openssl']).is_absolute() and os.access(tools['openssl'], os.X_OK))
        library = {name: tools['library'][name] for name in ('path', 'sha256', 'version')}
        provider = {'executable': tools['openssl'], 'library': library}
        archive = self.control.fixture.root / 'native-tools.zip'
        # Replace the inert reference archive with the actual standalone helper.
        package_tools(archive)
        self.control.inputs = replace(self.control.inputs, tools=self.control.inputs.tools | {'openssl': tools['openssl']},
                                      tools_archive=archive, tools_sha256=sha256_file(archive),
                                      native_providers={'file.cms-shared': provider})
        code = ('import sys\nsys.path.insert(0,' + repr(str(archive)) + ')\nLIBRARY=' + repr(library)
                + '\n' + NATIVE_CRYPTO + controls.CLI)
        self.control.binary = self.control.fixture.executable('lurker-native-control', code)

    def verify(self, host):
        result = self.control.execute(host)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'),
                         result['steps'][-1]['id'] if result['steps'] else 'no-executed-assertion')

    def test_native_three_envelopes_eight_restorations_and_invalid_key_refusal(self):
        self.verify('debian')

    def test_mac_recipe_with_native_crypto(self):
        self.verify('macos')
