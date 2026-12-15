"""Private certificate-generation and bound native-command fault controls."""

from dataclasses import replace
import sys
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.file_crypto.cms_certificates import certificate_fixtures
from lurker_lab.suites.file_crypto.cms_selection import select_provider
from lurker_lab.suites.file_crypto.file_catalog import CMS_CERTIFICATE_LABELS, cms_recipient_recipe
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
import test_workspace as fixtures


TOKEN = 'Private-CMS-generation-control-92837164'
OPENSSL = r'''
import os,pathlib,sys
a=sys.argv[1:];os.umask(0o077)
if a==['version']:
 print('OpenSSL 3.6.0 native fixture');raise SystemExit(0)
if a==['info','-modulesdir']:
 print('/inert/openssl/modules');raise SystemExit(0)
def value(flag):return pathlib.Path(a[a.index(flag)+1])
# FAIL_GENERATION
output=value('-out')
if a[0]=='req':
 value('-keyout').write_bytes(TOKEN.encode()+b'-ca')
 output.write_bytes(b'public authority fixture')
elif a[0]=='genpkey':
 output.write_bytes(TOKEN.encode()+output.name.encode())
 # WRONG_KEY
elif a[0]=='pkey':output.write_bytes(b'public fixture '+output.name.encode())
elif a[0]=='x509':output.write_bytes(b'certificate fixture '+output.name.encode())
else:raise SystemExit(2)
# WRONG_MODE
print(TOKEN,flush=True)
'''.replace('TOKEN', repr(TOKEN))


class CMSCertificateFixtureTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.openssl = self.fixture.executable('openssl-native', OPENSSL)
        self.library = self.fixture.root / 'libcrypto-fixture'
        self.library.write_bytes(b'inert native CMS reference library')
        archive = self.fixture.root / 'tools.zip'
        package_tools(archive)
        provider = {'executable': str(self.openssl), 'library': {'path': str(self.library), 'sha256': sha256_file(self.library), 'version': '3.6.0'}}
        self.inputs = replace(self.fixture.inputs, tools={'python': sys.executable, 'openssl': str(self.openssl)},
                              tools_archive=archive, tools_sha256=sha256_file(archive), native_providers={'file.cms-shared': provider})
        self.selected = select_provider(self.inputs)

    def execute(self):
        self.selected['sha256'] = sha256_file(self.openssl)
        def configure(recipe):
            recipe.clear()
            recipe.update(cms_recipient_recipe('debian'))
            recipe['assertions'] = recipe['assertions'][3:3 + 2 * len(CMS_CERTIFICATE_LABELS) + 2] + [assertion('cleanup-complete')]
        self.case = self.fixture.case('E01', configure)
        def exercise(case):
            environment = private_environment(case, self.inputs)
            payload = case.work / 'payload'
            payload.mkdir(mode=0o700)
            case.cleanup = 'unknown'
            try:
                certificate_fixtures(case, self.inputs, environment, self.selected, payload)
            finally:
                clean = cleanup_private_trees(case)
                case.cleanup = 'clean' if clean['clean'] else 'unknown'
            case.check('cleanup-complete', clean['clean'])
        result = self.case.run(exercise)
        self.assertEqual(result['cleanup'], 'clean')
        for root in (self.case.result_root, self.case.work):
            for path in root.rglob('*'):
                if path.is_file():
                    self.assertNotIn(TOKEN.encode(), path.read_bytes(), str(path))
        return result

    def test_distinct_private_credentials_and_native_output_withholding(self):
        self.assertEqual(self.execute()['status'], 'PASS')

    def test_unprivate_key_cannot_become_an_accepted_fixture(self):
        self.openssl.write_text(self.openssl.read_text().replace('# WRONG_MODE', "if output.suffix=='.key':output.chmod(0o644)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'credentials-private'))

    def test_reused_private_keys_fail_the_distinct_recipient_assertion(self):
        self.openssl.write_text(self.openssl.read_text().replace('# WRONG_KEY', "output.write_bytes(b'inert duplicated private key')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'recipient-credentials-distinct'))

    def test_changed_library_refuses_native_exec_before_any_key_is_generated(self):
        self.library.write_bytes(b'replaced reference library')
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'fixture-ca-exit'))
