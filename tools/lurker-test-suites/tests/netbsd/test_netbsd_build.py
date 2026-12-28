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
from lurker_build.engine.netbsd_build import build_netbsd
from lurker_build.engine.pkg_build import build_pkg, payload_expectations
from netbsd import test_netbsd_package as native_fixtures
import test_workspace as fixtures
from packages.test_unix_stage import payload


class BsdPayloadExpectationControls(unittest.TestCase):
    def stage(self):
        from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
        _, manifest = payload('a'*40)
        manifest['files'].update({name: {'sha256': '7' * 64, 'executable': False} for name in DESKTOP_PATHS})
        manifest['os'] = 'NetBSD'
        return {'sha256': 'b'*64, 'observation': {'valid': True, 'archive_sha256': 'b'*64, 'source_commit': 'a'*40,
                'manifest': manifest, 'manifest_sha256': 'c'*64}}

    def test_netbsd_uses_its_native_prefix_without_changing_staged_product_bytes(self):
        staged = self.stage()
        identity = SimpleNamespace(system='NetBSD', arch=staged['observation']['manifest']['architecture'])
        files = payload_expectations(staged, {'commit': 'a'*40}, identity)
        self.assertTrue(all(name.startswith('usr/pkg/') for name in files))
        self.assertEqual(files['usr/pkg/bin/lurker'], staged['observation']['manifest']['files']['bin/lurker'])
        self.assertEqual(files['usr/pkg/share/lurker/manifest.json']['sha256'], 'c'*64)

    def test_native_pkg_format_rejects_netbsd_before_any_builder_or_host_command(self):
        with self.assertRaisesRegex(ValueError, 'FreeBSD or DragonFly'):
            build_pkg(None, None, SimpleNamespace(system='NetBSD'), None)

    def test_wrong_source_or_native_architecture_cannot_borrow_a_valid_payload(self):
        staged = self.stage()
        architecture = staged['observation']['manifest']['architecture']
        for product, arch in (({'commit': 'd'*40}, architecture), ({'commit': 'a'*40}, 'other')):
            with self.subTest(product=product, architecture=arch), self.assertRaises(ValueError):
                payload_expectations(staged, product, SimpleNamespace(system='NetBSD', arch=arch))


@unittest.skipUnless(platform.system() == 'NetBSD', 'native NetBSD package creation and inspection are required')
class NativeNetbsdBuilderControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.source = self.fixture.root, self.fixture.source
        self.contents, manifest = payload(self.fixture.product['commit'])
        manifest.update(os='NetBSD', architecture=platform.machine())
        archive = self.root/'staged.tar.gz'
        archive.write_bytes(b'inert preverified staging protocol fixture')
        self.stage = {'archive': archive, 'sha256': sha256_file(archive),
                      'observation': {'valid': True, 'archive_sha256': sha256_file(archive), 'source_commit': self.fixture.product['commit'],
                                      'manifest': manifest, 'manifest_sha256': hashlib.sha256(json_bytes(manifest)).hexdigest()}}
        self.identity = SimpleNamespace(system='NetBSD', host_id='netbsd', arch=platform.machine(), release=platform.release())
        self.expected = payload_expectations(self.stage, self.fixture.product, self.identity)
        self.contents = {'usr/pkg/' + name: value for name, value in self.contents.items()}
        self.contents['usr/pkg/share/lurker/manifest.json'] = json_bytes(manifest)
        self.seed = self.root/'seed.tgz'
        script = self.source/'tools/lurker-build/src/packaging/build-bsd-package.py'
        script.parent.mkdir(parents=True)
        script.write_text('import pathlib,shutil,sys\nshutil.copyfile(' + repr(str(self.seed)) + ',pathlib.Path(sys.argv[sys.argv.index("--output")+1]))\n')
        tool_archive = self.root/'tools.zip'
        frozen = package_tools(tool_archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable},
                              tools_archive=tool_archive, tools_sha256=frozen['sha256'])

    def seed_package(self):
        native = native_fixtures.NativeNetbsdPackageControls()
        native.root = self.root/'native-seed'
        native.root.mkdir()
        native.files, native.fixture = self.expected, SimpleNamespace(contents=self.contents)
        native.build().rename(self.seed)
        self.native = {'schema': 1, 'system': 'NetBSD', 'release': platform.release(), 'architecture': native.architecture,
                       'pkgtools_version': native.tools, 'dependencies': [], 'database': '/usr/pkg/pkgdb',
                       'refcount_database': '/usr/pkg/pkgdb.refcount', 'paths': {}, 'native_tools': {}}

    def run_builder(self):
        def configure(recipe):
            recipe['assertions'] = [item for item in recipe['assertions'] if item['id'] in {'native-package-exit', 'native-package-valid'}]
        case = self.fixture.case('B05', configure, host='netbsd')
        state = {'staged': self.stage}
        with patch('lurker_build.engine.netbsd_build.observe_inputs', return_value=self.native):
            result = case.run(lambda current: build_netbsd(current, self.inputs, self.identity, state))
        return result, state

    def test_native_package_is_published_only_after_independent_payload_and_metadata_audit(self):
        self.seed_package()
        result, state = self.run_builder()
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(state['candidate']['files'], self.expected)
        self.assertEqual(sha256_file(state['candidate']['path']), result['artifact_sha256'])
        self.assertTrue(any(name.endswith('-candidate.tgz') for name in result['evidence']))

    def test_successful_wrapper_with_changed_payload_is_a_fixed_failed_assertion(self):
        self.contents['usr/pkg/bin/lurker'] = b'changed inert product bytes'
        self.seed_package()
        result, state = self.run_builder()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'native-package-valid'))
        self.assertNotIn('candidate', state)

    def test_successful_wrapper_with_no_package_is_a_fixed_failed_assertion(self):
        self.native = {}
        (self.source/'tools/lurker-build/src/packaging/build-bsd-package.py').write_text('raise SystemExit(0)\n')
        result, state = self.run_builder()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'native-package-valid'))
        self.assertNotIn('candidate', state)
