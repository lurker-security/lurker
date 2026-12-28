from dataclasses import replace
import hashlib
import platform
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import historical_tools  # noqa: F401
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_build.common.source import package_tools
from lurker_build.engine.openbsd_build import build_openbsd
from lurker_build.engine.pkg_build import build_pkg, payload_expectations
from openbsd import test_openbsd_metadata as native_fixtures
import test_workspace as fixtures
from packages.test_unix_stage import payload


class OpenbsdPayloadExpectationControls(unittest.TestCase):
    def test_native_prefix_and_bytes_come_from_the_verified_openbsd_stage(self):
        from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
        _, manifest = payload('a'*40)
        manifest['files'].update({name: {'sha256': '7' * 64, 'executable': False} for name in DESKTOP_PATHS})
        manifest['os'] = 'OpenBSD'
        staged = {'sha256': 'b'*64, 'observation': {'valid': True, 'archive_sha256': 'b'*64, 'source_commit': 'a'*40,
                  'manifest': manifest, 'manifest_sha256': 'c'*64}}
        actual = payload_expectations(staged, {'commit': 'a'*40}, SimpleNamespace(system='OpenBSD', arch=manifest['architecture']))
        self.assertTrue(all(name.startswith('usr/local/') for name in actual))
        self.assertEqual(actual['usr/local/bin/lurker'], manifest['files']['bin/lurker'])
        self.assertEqual(actual['usr/local/share/lurker/manifest.json']['sha256'], 'c'*64)

    def test_other_formats_and_hosts_cannot_dispatch_the_openbsd_builder(self):
        with self.assertRaises(ValueError):
            build_pkg(None, None, SimpleNamespace(system='OpenBSD'), None)
        with self.assertRaises(ValueError):
            build_openbsd(None, None, SimpleNamespace(system='FreeBSD', host_id='freebsd'), None)


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD package creation and isolated audit are required')
class NativeOpenbsdBuilderControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.source = self.fixture.root, self.fixture.source
        self.contents, manifest = payload(self.fixture.product['commit'])
        manifest.update(os='OpenBSD', architecture=platform.machine())
        archive = self.root/'staged.tar.gz'
        archive.write_bytes(b'inert preverified OpenBSD staging control')
        self.stage = {'archive': archive, 'sha256': sha256_file(archive),
                      'observation': {'valid': True, 'archive_sha256': sha256_file(archive), 'source_commit': self.fixture.product['commit'],
                                      'manifest': manifest, 'manifest_sha256': hashlib.sha256(json_bytes(manifest)).hexdigest()}}
        self.identity = SimpleNamespace(system='OpenBSD', host_id='openbsd', arch=platform.machine(), release=platform.release())
        self.expected = payload_expectations(self.stage, self.fixture.product, self.identity)
        self.contents = {'usr/local/'+name: value for name, value in self.contents.items()}
        self.contents['usr/local/share/lurker/manifest.json'] = json_bytes(manifest)
        self.seed = self.root/'seed.tgz'
        script = self.source/'tools/lurker-build/src/packaging/build-bsd-package.py'
        script.parent.mkdir(parents=True)
        script.write_text('import pathlib,shutil,sys\nshutil.copyfile('+repr(str(self.seed))+',pathlib.Path(sys.argv[sys.argv.index("--output")+1]))\n')
        tool_archive = self.root/'tools.zip'
        frozen = package_tools(tool_archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable},
                              tools_archive=tool_archive, tools_sha256=frozen['sha256'])

    def seed_package(self):
        native = native_fixtures.NativeOpenbsdMetadataControls()
        native.setUp()
        self.addCleanup(native.doCleanups)
        native.files, native.contents = self.expected, self.contents
        native.build().rename(self.seed)
        self.native = {'schema': 1, 'system': 'OpenBSD', 'release': platform.release(), 'architecture': platform.machine(),
                       'dependencies': native.dependencies, 'wantlibs': native.wantlibs, 'database': '/var/db/pkg', 'paths': {}, 'toolchain': {}}

    def run_builder(self):
        def configure(recipe):
            recipe['assertions'] = [item for item in recipe['assertions'] if item['id'] in {'native-package-exit', 'native-package-valid'}]
        case = self.fixture.case('B05', configure, host='openbsd')
        state = {'staged': self.stage}
        with patch('lurker_build.engine.openbsd_build.observe_inputs', return_value=self.native):
            result = case.run(lambda current: build_openbsd(current, self.inputs, self.identity, state))
        return result, state

    def test_publication_requires_the_complete_independent_native_audit(self):
        self.seed_package()
        result, state = self.run_builder()
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(state['candidate']['files'], self.expected)
        self.assertEqual(sha256_file(state['candidate']['path']), result['artifact_sha256'])
        self.assertTrue(any(name.endswith('-candidate.tgz') for name in result['evidence']))

    def test_successful_wrapper_with_changed_payload_receives_a_fixed_failed_assertion(self):
        self.contents['usr/local/bin/lurker'] = b'changed inert product bytes'
        self.seed_package()
        result, state = self.run_builder()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'native-package-valid'))
        self.assertNotIn('candidate', state)

    def test_successful_wrapper_without_a_package_receives_a_fixed_failed_assertion(self):
        self.native = {}
        (self.source/'tools/lurker-build/src/packaging/build-bsd-package.py').write_text('raise SystemExit(0)\n')
        result, state = self.run_builder()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'native-package-valid'))
        self.assertNotIn('candidate', state)
