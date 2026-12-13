import hashlib
import json
from pathlib import Path
import struct
import tarfile
import unittest

import test_netbsd_package as fixtures
from lurker_lab.suites import portable_netbsd as reader
from test_elf_libraries import elf_fixture


def executable(*needed, loader=reader.LOADER, rpath=None):
    data = bytearray(elf_fixture(needed, rpath))
    data[7] = 0
    if rpath is not None:
        # Use the synthetic SONAME string as a DT_RPATH.
        struct.pack_into('<Q', data, 0x100 + 16 * (2 + len(needed)), 15)
    struct.pack_into('<H', data, 56, 3)
    struct.pack_into('<IIQQQQQQ', data, 176, 3, 4, len(data), 0, 0, len(loader) + 1, 0, 1)
    return bytes(data) + loader.encode() + b'\0'


class ExecutableTests(unittest.TestCase):
    def test_reads_native_libraries_without_executing_the_file(self):
        binary = executable('libc.so.12', rpath='/usr/pkg/lib:/usr/X11R7/lib')
        self.assertEqual(reader.executable_dependencies(binary), {'libc.so.12', reader.LOADER})

    def test_rejects_unsafe_search_paths_and_foreign_interpreter(self):
        for options in ({'loader': '/usr/libexec/ld.other'}, {'rpath': '/tmp'}, {'rpath': '/usr/lib:'}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                reader.executable_dependencies(executable('libc.so.12', **options))


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.NetbsdArchiveControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.data = {}
        self.records = []
        libraries = {'libc.so.12': '/lib/libc.so.12.224', reader.LOADER: '/libexec/ld.elf_so',
                     'librefuse.so.2': '/usr/lib/librefuse.so.2.0'}
        for name in sorted(reader.PROGRAMS):
            needed = ['libc.so.12'] + (['librefuse.so.2'] if name == reader.CRYFS else [])
            self.data[name] = executable(*needed)
            deps = [{'bundled': False, 'name': lib, 'path': libraries[lib], 'sha256': 'b' * 64}
                    for lib in [*needed, reader.LOADER]]
            self.records.append({'file': name, 'bundled': True, 'dependencies': deps})
        for name, path in libraries.items():
            self.records.append({'file': str(Path(path).parent / name), 'bundled': False, 'dependencies': []})
        for name in ('LURKER-LICENSE', 'fonts/README.md', 'fonts/InterTight-OFL.txt', 'fonts/JetBrainsMono-OFL.txt',
                     'cryfs/LICENSE.txt', 'rust/test-1/LICENSE'):
            self.data[reader.LICENSES + name] = b'notice'
        self.rev = 'c' * 40

    def package(self, *, change=None, mutate=None):
        json_data = lambda data: json.dumps(data).encode()
        notices = {'source_commit': self.rev, 'products': list(reader.PRODUCTS),
                   'packages': [{'name': 'test', 'version': '1', 'notices': ['LICENSE']}]}
        self.data[reader.NOTICES] = json_data(notices)

        def record(name):
            return {'sha256': sha(self.data[name]), 'executable': name in reader.PROGRAMS}

        rust = {'source_commit': self.rev, 'backend': 'binaries', 'os': 'NetBSD', 'architecture': 'amd64',
                'files': {name: {'sha256': sha(self.data['bin/' + name])} for name in reader.PRODUCTS},
                'rust_notices': {'files': {name: record(reader.LICENSES + 'rust/' + name)
                                           for name in ('packages.json', 'test-1/LICENSE')}}}
        engine = {'backend': 'cryfs', 'target': {'os': 'NetBSD', 'machine': 'amd64'},
                  'sha256': sha(self.data[reader.CRYFS]), 'license_files': {'LICENSE.txt': sha(b'notice')},
                  'native_build': {'fuse_api': 29, 'fuse_entrypoint': '__fuse_main', 'fuse_provider': 'NetBSD base ReFUSE'}}
        self.data[reader.RUST] = json_data(rust)
        self.data[reader.ENGINE] = json_data(engine)
        manifest = {'schema': 1, 'source_commit': self.rev, 'architecture': 'amd64', 'os': 'NetBSD',
                    'selected_backends': ['cgd', 'cryfs'], 'bundled_artifacts': ['cryfs'],
                    'host_tools': reader.HOST_TOOLS.copy(), 'native_dependencies': self.records,
                    'desktop_runtime': {'display_sessions': {'X11': {'libraries': ['lib' + lib for lib in reader.DISPLAY]}}},
                    'files': {name: record(name) for name in self.data if name != reader.MANIFEST}}
        if mutate:
            mutate(manifest)
        self.data[reader.MANIFEST] = json_data(manifest)
        self.fixture.files = {reader.PREFIX + name: record(name) for name in self.data}
        self.fixture.contents = {reader.PREFIX + name: value for name, value in self.data.items()}
        return self.fixture.archive(change)

    def test_direct_file_has_native_inventory_and_revision(self):
        version, files, commit, _, build, deps = reader.inspect_archive(self.package())
        self.assertEqual((version, commit, build['release'], deps), ('0.1.0', self.rev, '11.1', ['sudo-1.9.17p1']))
        self.assertEqual(files, self.fixture.files)

    def test_rejects_untrusted_manifest_claims(self):
        for mutate in (lambda m: m.update(os='FreeBSD'), lambda m: m.update(source_commit='e' * 40),
                       lambda m: m['host_tools'].update(newfs='/tmp/newfs'),
                       lambda m: m['files']['bin/lurker'].update(sha256='a' * 64),
                       lambda m: m.update(selected_backends=['cgd'])):
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                reader.inspect_archive(self.package(mutate=mutate))

    def test_wrong_dependency_paths_and_missing_elf_requirements(self):
        dep = self.records[0]['dependencies'][0]
        dep['path'] = '/tmp/libc.so.12'
        with self.assertRaisesRegex(ValueError, 'location'):
            reader.inspect_archive(self.package())
        self.records[0]['dependencies'].pop(0)
        with self.assertRaisesRegex(ValueError, 'ELF requirements'):
            reader.inspect_archive(self.package())

    def test_rejects_links_unplanned_files_and_wrong_checksum(self):
        def corrupt(entries):
            member, data = entries['+CONTENTS']
            entries['+CONTENTS'] = member, data.replace(b'MD5:', b'BAD:')

        for change in (lambda e: setattr(e['bin/lurker'][0], 'type', tarfile.SYMTYPE), corrupt):
            with self.subTest(change=change), self.assertRaises(ValueError):
                reader.inspect_archive(self.package(change=change))
        self.data[reader.LICENSES + 'unplanned'] = b'extra'
        with self.assertRaisesRegex(ValueError, 'notice set'):
            reader.inspect_archive(self.package())
