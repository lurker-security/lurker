from copy import deepcopy
from dataclasses import replace
import hashlib
from pathlib import Path
import platform
import sys
from types import SimpleNamespace
import unittest

import historical_tools  # noqa: F401
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_build.common.source import package_tools
from lurker_build.engine.deb_build import ASSETS, payload_expectations
from lurker_build.engine.linux_build import build_linux
from lurker_lab.common.formats.rpm_headers import DEPENDENCIES
from packages import test_rpm_package as native_fixtures
import test_workspace as fixtures
from packages.test_unix_stage import payload


@unittest.skipUnless(native_fixtures.native_distribution() in DEPENDENCIES, 'native Fedora or openSUSE RPM tools are required')
class NativeRpmBuilderControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.source = self.fixture.root, self.fixture.source
        self.assets = {}
        for name in ASSETS:
            path = self.source/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('inert integration ' + name).encode())
            self.assets[name] = sha256_file(path)
        self.stage_data, manifest = payload(self.fixture.product['commit'])
        manifest['native_dependencies'][0]['dependencies'] = [{'required_versions': ['GLIBC_2.9', 'GLIBC_2.39']}]
        staged = self.root/'staged.tar.gz'
        staged.write_bytes(b'inert preverified staging protocol fixture')
        self.stage = {'archive': staged, 'sha256': sha256_file(staged),
                      'observation': {'valid': True, 'archive_sha256': sha256_file(staged), 'manifest': manifest,
                                      'manifest_sha256': hashlib.sha256(json_bytes(manifest)).hexdigest()}}
        self.expected = payload_expectations(self.stage, self.assets)
        self.contents = {}
        for name, record in self.expected.items():
            if 'symlink' in record:
                continue
            private = name.removeprefix('usr/lib/lurker/')
            if private == 'share/lurker/manifest.json':
                data = json_bytes(manifest)
            elif private in self.stage_data:
                data = self.stage_data[private]
            else:
                source = next(source for source, destination in ASSETS.items() if destination == name)
                data = (self.source/source).read_bytes()
            self.contents[name] = data
        self.seed = self.root/'seed.rpm'
        script = self.source/'tools/lurker-build/src/packaging/build-linux-package.py'
        script.parent.mkdir(parents=True)
        script.write_text('import pathlib,shutil,sys\nshutil.copyfile(' + repr(str(self.seed)) + ',pathlib.Path(sys.argv[sys.argv.index("--output")+1]))\n')
        archive = self.root/'tools.zip'
        packed = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable},
                              tools_archive=archive, tools_sha256=packed['sha256'])
        self.identity = SimpleNamespace(system='Linux', distribution=native_fixtures.native_distribution(), arch=platform.machine())

    def case(self):
        def configure(recipe):
            recipe['assertions'] = [item for item in recipe['assertions'] if item['id'] in {'native-package-exit', 'native-package-valid'}]
        return self.fixture.case('B05', configure, host='fedora' if self.identity.distribution == 'fedora' else 'opensuse')

    def seed_package(self):
        native = native_fixtures.NativeRpmInspectionControls()
        native.root, native.files, native.distribution = self.root, deepcopy(self.expected), self.identity.distribution
        native.build(contents=self.contents).rename(self.seed)

    def test_native_rpm_is_published_only_after_header_and_cpio_match(self):
        self.seed_package()
        state = {'staged': self.stage}
        result = self.case().run(lambda case: build_linux(case, self.inputs, self.identity, state, self.assets, "rpm"))
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(state['candidate']['files'], self.expected)
        self.assertEqual(state['candidate']['glibc_floor'], '2.39')
        self.assertEqual(sha256_file(state['candidate']['path']), result['artifact_sha256'])
        self.assertTrue(any(name.endswith('-candidate.rpm') for name in result['evidence']))

    def test_successful_wrapper_with_changed_product_bytes_is_a_fixed_failed_assertion(self):
        self.contents['usr/lib/lurker/bin/lurker'] = b'changed inert product bytes'
        self.seed_package()
        state = {'staged': self.stage}
        result = self.case().run(lambda case: build_linux(case, self.inputs, self.identity, state, self.assets, "rpm"))
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'native-package-valid'))
        self.assertNotIn('candidate', state)

    def test_successful_wrapper_with_no_rpm_is_a_fixed_failed_assertion(self):
        (self.source/'tools/lurker-build/src/packaging/build-linux-package.py').write_text('raise SystemExit(0)\n')
        state = {'staged': self.stage}
        result = self.case().run(lambda case: build_linux(case, self.inputs, self.identity, state, self.assets, "rpm"))
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'native-package-valid'))
        self.assertNotIn('candidate', state)
