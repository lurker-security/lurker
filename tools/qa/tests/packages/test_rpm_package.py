from lurker_lab.common.scratch import scratch_root
from pathlib import Path
import platform
import tempfile
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.formats.rpm_headers import DEPENDENCIES
from lurker_lab.common.formats.rpm_package import inspect_rpm
from packages import test_rpm_headers as fixtures


def native_distribution():
    if platform.system() != 'Linux':
        return None
    values = [line[3:].strip().strip('"') for line in Path('/etc/os-release').read_text().splitlines() if line.startswith('ID=')]
    return values[0] if len(values) == 1 else None


@unittest.skipUnless(native_distribution() in DEPENDENCIES, 'native Fedora or openSUSE RPM tools are required')
class NativeRpmInspectionControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='lurker-rpm-control-', dir=scratch_root())
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.distribution = native_distribution()
        self.files = fixtures.files()

    def build(self, *, scriptlet=False, contents=None):
        image = self.root / 'image'
        for name, record in self.files.items():
            path = image / name
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            if 'symlink' in record:
                path.symlink_to(record['symlink'])
            else:
                # These bytes are inert. This package is never installed and
                # gives no native product or backend qualification credit.
                data = contents[name] if contents is not None else b'inert native RPM control bytes: ' + name.encode()
                path.write_bytes(data)
                path.chmod(0o755 if record['executable'] else 0o644)
                record['sha256'] = sha256_file(path)
        spec = self.root / 'lurker.spec'
        requirements = ''.join('Requires: ' + name + '\n' for name in sorted(DEPENDENCIES[self.distribution]))
        spec.write_text('Name: lurker\nVersion: 0.1.0\nRelease: 1\nSummary: Inert tool control\nLicense: GPL-3.0-only\nAutoReqProv: no\n'
                        + requirements + 'Requires: glibc >= 2.39\n\n%description\nInert native audit control.\n\n%install\nmkdir -p %{buildroot}\ncp -a '
                        + str(image) + '/usr %{buildroot}/\n\n%files\n%defattr(-,root,root,-)\n/usr/bin/lurker\n/usr/bin/lurker-desktop\n/usr/lib/lurker\n'
                        + ''.join('/' + path + '\n' for path in sorted(self.files) if path.startswith('usr/share/'))
                        + ('\n%post\n/bin/true\n' if scriptlet else ''))
        value = native_query(self.root, 'build', ['/usr/bin/rpmbuild', '--define', '_topdir ' + str(self.root),
                             '--define', '__os_install_post %{nil}', '--define', 'debug_package %{nil}',
                             '--define', '_build_id_links none', '-bb', str(spec)], timeout=120)
        self.assertEqual(value['exit'], 0, 'native inert RPM build failed; inspect the native query journal')
        packages = list((self.root/'RPMS').glob('*/lurker-*.rpm'))
        self.assertEqual(len(packages), 1)
        return packages[0]

    def test_native_headers_and_cpio_match_the_independent_fixture_inventory(self):
        package = self.build()
        actual = inspect_rpm(package, sha256_file(package), self.files, '0.1.0', platform.machine(), self.distribution, '2.39', self.root/'audit')
        self.assertTrue(actual['valid'])
        self.assertTrue(actual['hooks_absent'])
        self.assertEqual(actual['files'], self.files)
        self.assertEqual(actual['sha256'], sha256_file(package))
        self.assertTrue((self.root/'audit/payload/result.json').is_file())

    def test_scriptlet_is_rejected_before_any_payload_extraction_or_installation(self):
        package = self.build(scriptlet=True)
        with self.assertRaisesRegex(ValueError, 'scriptlet'):
            inspect_rpm(package, sha256_file(package), self.files, '0.1.0', platform.machine(), self.distribution, '2.39', self.root/'audit')
        self.assertFalse((self.root/'audit/payload').exists())
