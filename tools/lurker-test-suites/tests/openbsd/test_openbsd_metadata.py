from lurker_lab.common.scratch import scratch_root
import base64
import hashlib
from pathlib import Path
import platform
import re
import shutil
import tarfile
import tempfile
import unittest

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.formats.openbsd_metadata import inspect_plist, validate_dependencies, validate_wantlibs


def metadata():
    description = b'encrypted storage manager\nInert independent package control\n'
    contents = {'usr/local/'+name: ('inert OpenBSD '+name).encode() for name in
                [*sorted(DESKTOP_PATHS), 'bin/lurker', 'bin/lurker-helper', 'bin/lurker-desktop', 'share/lurker/manifest.json', 'libexec/lurker/runtime/data']}
    files = {name: {'sha256': hashlib.sha256(data).hexdigest(), 'executable': '/bin/' in name} for name, data in contents.items()}
    files['usr/local/libexec/lurker/runtime/current'] = {'symlink': 'data'}
    sizes = {name: len(data) for name, data in contents.items()}
    dependencies = {'security/sudo,-main': ['sudo-*', 'sudo-1.9.17.2p1']}
    wantlibs = ['X11.18.2', 'c.100.3']
    lines = ['@name lurker-0.1.0', '@comment pkgpath=security/lurker ftp=no', '@arch amd64', '+DESC',
             '@sha '+base64.b64encode(hashlib.sha256(description).digest()).decode(), '@size '+str(len(description)),
             '@depend security/sudo,-main:sudo-*:sudo-1.9.17.2p1', '@wantlib X11.18.2', '@wantlib c.100.3',
             '@cwd /usr/local', '@owner root', '@group wheel']
    for name, record in sorted(files.items()):
        lines.append(name.removeprefix('usr/local/'))
        if 'symlink' in record:
            lines.append('@symlink '+record['symlink'])
        else:
            lines += ['@sha '+base64.b64encode(bytes.fromhex(record['sha256'])).decode(), '@size '+str(sizes[name]), '@ts 1700000000']
    return ('\n'.join(lines)+'\n').encode(), files, contents, dependencies, wantlibs, sizes, description


class OpenbsdMetadataControls(unittest.TestCase):
    def setUp(self):
        self.data, self.files, self.contents, self.dependencies, self.wantlibs, self.sizes, self.description = metadata()

    def inspect(self, data=None, **changes):
        request = {'data': self.data if data is None else data, 'files': self.files, 'version': '0.1.0', 'architecture': 'amd64',
                   'dependencies': self.dependencies, 'wantlibs': self.wantlibs, 'sizes': self.sizes, 'description': self.description}
        return inspect_plist(**(request | changes))

    def test_complete_native_identity_payload_sha_sizes_links_and_dependencies_are_data(self):
        result = self.inspect()
        self.assertTrue(result['executable_directives_absent'])
        self.assertEqual(result['files'], sorted(self.files))
        self.assertEqual(result['sizes'], self.sizes)
        self.assertEqual(len(result['timestamps']), len(self.sizes))

    def test_wrong_description_identity_architecture_prefix_or_checksum_cannot_pass(self):
        for old, new in [(b'@name lurker-0.1.0', b'@name other-0.1.0'), (b'@arch amd64', b'@arch *'),
                         (b'pkgpath=security/lurker', b'pkgpath=security/other'), (b'@cwd /usr/local', b'@cwd /etc'),
                         (b'@owner root', b'@owner adjutant'), (b'@size ', b'@size 9'), (b'@sha ', b'@sha invalid-'),
                         (b'@ts 1700000000', b'@ts -1')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.inspect(self.data.replace(old, new))
        with self.assertRaises(ValueError):
            self.inspect(description=self.description+b'changed')

    def test_executable_directives_special_actions_and_unplanned_metadata_are_rejected(self):
        for line in [b'@exec /bin/false', b'@unexec /bin/false', b'@newuser unapproved', b'@tag anything',
                     b'@mode 4755', b'@sample /etc/unapproved', b'@option manual-installation', b'@cwd /tmp', b'extra-path']:
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.inspect(self.data+line+b'\n')

    def test_duplicate_missing_or_substituted_dependency_and_library_metadata_is_rejected(self):
        for old, new in [(b'@wantlib c.100.3\n', b''), (b'@wantlib c.100.3\n', b'@wantlib c.100.3\n@wantlib c.100.3\n'),
                         (b'sudo-1.9.17.2p1', b'sudo-1.9.0'), (b'@symlink data', b'@symlink other')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.inspect(self.data.replace(old, new))

    def test_dependency_owner_pattern_package_paths_and_unique_owners_are_strict(self):
        for path in ('../sudo', '/security/sudo', 'security/../sudo', 'security/..,sudo', 'security/sudo\n@exec command'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_dependencies({path: ['sudo-*', 'sudo-1.9.17.2p1']})
        for record in (['*', 'sudo-1.9.17.2p1'], ['sudo-*', 'sudo'], ['sudo-*', '-option'], ['sudo-*', 'sudo-1.0;command']):
            with self.subTest(record=record), self.assertRaises(ValueError):
                validate_dependencies({'security/sudo': record})
        with self.assertRaises(ValueError):
            validate_dependencies(self.dependencies | {'other/sudo': ['sudo-*', 'sudo-1.9.17.2p1']})

    def test_ambiguous_lines_incomplete_sizes_and_unordered_library_requirements_are_rejected(self):
        for data in (self.data[:-1], self.data+b'\n', self.data.replace(b'@cwd', b'\0@cwd'), self.data.replace(b'\n', b'\r\n')):
            with self.subTest(data=data[-20:]), self.assertRaises(ValueError):
                self.inspect(data)
        with self.assertRaises(ValueError):
            self.inspect(sizes={})
        for libraries in (['c.100.3', 'X11.18.2'], ['c.100.3', 'c.100.3'], ['c.*'], ['c.100.3\n@exec cmd']):
            with self.subTest(libraries=libraries), self.assertRaises(ValueError):
                validate_wantlibs(libraries)


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD pkg_create and dependency metadata are required')
class NativeOpenbsdMetadataControls(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='lurker-lab-openbsd-package-', dir=scratch_root()))
        self.retained = False
        self.addCleanup(lambda: None if self.retained else shutil.rmtree(self.root))
        _, self.files, self.contents, _, _, _, _ = metadata()

    def query(self, label, argv):
        try:
            result = native_query(self.root, label, argv, timeout=60, limit=1024**2)
        except BaseException:
            self.retained = True
            raise
        errors = Path(result['stderr']['path']).read_text()
        allowed = ('', 'no MAINTAINER\n') if label == 'build' else ('',)
        if result['exit'] != 0 or errors not in allowed:
            self.retained = True
        self.assertEqual(result['exit'], 0, 'inert native package control retained at '+str(self.root))
        self.assertIn(errors, allowed, 'inert native package control retained at '+str(self.root))
        return Path(result['stdout']['path']).read_text().strip()

    def build(self, *, script=False):
        image = self.root/'image'
        for name, record in self.files.items():
            path = image/name
            path.parent.mkdir(parents=True, exist_ok=True)
            if 'symlink' in record:
                path.symlink_to(record['symlink'])
            else:
                path.write_bytes(self.contents[name])
                path.chmod(0o755 if record['executable'] else 0o644)
        owner = self.query('owner', ['/usr/sbin/pkg_info', '-E', '/usr/local/bin/sudo']).splitlines()[0].split()[-1]
        pkgpath = self.query('pkgpath', ['/usr/sbin/pkg_info', '-q', '-P', owner])
        stem = re.fullmatch(r'(.+)-[0-9][A-Za-z0-9._+-]*', owner)[1]
        self.dependencies = {pkgpath: [stem+'-*', owner]}
        library = next(path.name for path in sorted(Path('/usr/lib').glob('libc.so.*')) if re.fullmatch(r'libc\.so\.[0-9]+\.[0-9]+', path.name))
        self.wantlibs = [library.removeprefix('lib').replace('.so.', '.')]
        self.architecture = platform.machine()
        ports = self.root/'ports'
        ports.mkdir()
        plist = self.root/'plist'
        extra = '@exec /usr/bin/touch '+str(self.root/'must-not-exist')+'\n' if script else ''
        plist.write_text('@owner root\n@group wheel\n'+'\n'.join(sorted(name.removeprefix('usr/local/') for name in self.files))+'\n'+extra)
        package = self.root/'lurker-0.1.0.tgz'
        self.query('build', ['/usr/sbin/pkg_create', '-B', str(image), '-p', '/usr/local', '-D', 'FULLPKGPATH=security/lurker',
                             '-D', 'PORTSDIR='+str(ports), '-D', 'COMMENT=encrypted storage manager', '-A', self.architecture,
                             '-d', '-Inert independent package control', '-f', str(plist), '-P', pkgpath+':'+stem+'-*:'+owner,
                             '-W', self.wantlibs[0], str(package)])
        return package

    def inspect(self, package):
        with tarfile.open(package, 'r:gz') as source:
            self.controls = {name: source.extractfile(name).read() for name in ('+CONTENTS', '+DESC')}
            self.sizes = {'usr/local/'+member.name: member.size for member in source if member.isfile() and not member.name.startswith('+')}
        return inspect_plist(self.controls['+CONTENTS'], self.files, '0.1.0', self.architecture,
                             self.dependencies, self.wantlibs, self.sizes, self.controls['+DESC'])

    def test_real_native_package_metadata_matches_independent_payload_and_dependencies(self):
        value = self.inspect(self.build())
        self.assertEqual(value['dependencies'], self.dependencies)
        self.assertEqual(value['wantlibs'], self.wantlibs)
        self.assertEqual(value['files'], sorted(self.files))
        self.assertTrue(value['executable_directives_absent'])

    def test_real_native_executable_directive_is_rejected_without_running_it(self):
        package = self.build(script=True)
        with self.assertRaises(ValueError):
            self.inspect(package)
        self.assertFalse((self.root/'must-not-exist').exists())
