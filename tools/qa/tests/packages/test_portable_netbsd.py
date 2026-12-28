import hashlib
import json
from pathlib import Path
import struct
import tarfile
import unittest
from unittest.mock import patch

from packages.test_desktop_assets import artwork
from lurker_lab.common.transport.ssh import Identity

from netbsd import test_netbsd_package as fixtures
from lurker_lab.suites.packages import portable_netbsd as reader
from packages.test_elf_libraries import elf_fixture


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
        libraries = {'libc.so.12': '/lib/libc.so.12.224', reader.LOADER: '/libexec/ld.elf_so'}
        for name in sorted(reader.BINARIES):
            needed = ['libc.so.12', *sorted(reader.PRIVATE_LINKS.get(name, set()))]
            if name in reader.PROVIDERS:
                data = bytearray(elf_fixture(needed, Path(name).name))
                data[7] = 2
                self.data[name] = bytes(data)
            else:
                self.data[name] = executable(*needed)
                needed.append(reader.LOADER)
            deps = [{'bundled': lib in reader.NETBSD_LIBS, 'name': lib,
                     'path': libraries.get(lib, reader.NETBSD_PRIVATE + lib), 'sha256': 'b' * 64} for lib in needed]
            self.records.append({'file': name, 'bundled': True, 'dependencies': deps})
        for record in self.records:
            for dep in record['dependencies']:
                if dep['bundled']:
                    dep['sha256'] = sha(self.data[dep['path']])
        self.data["share/lurker/sources/netbsd-fuse/fuse-access.patch"] = b"access"
        self.data["share/lurker/sources/netbsd-fuse/perfuse-private.patch"] = b"relay"
        self.data["share/lurker/sources/netbsd-fuse/cryfs-sync.patch"] = b"sync"
        self.data[reader.NETBSD_PROVIDERS] = json.dumps({
            'original_sources': {}, 'patched_sources': {},
            'patch_sha256': sha(b"access"), 'relay_patch_sha256': sha(b"relay"), 'cryfs_patch_sha256': sha(b"sync"),
            'kind': 'netbsd-private-fuse', 'os': 'NetBSD', 'architecture': 'amd64',
            'features': {'puffs_access_abi_version': 1, 'perfuse_access_cache_version': 1,
                         'refuse_access_policy_version': 2, 'refuse_cryfs_sync_version': 1},
            'libraries': {Path(name).name: sha(self.data[name]) for name in reader.PROVIDERS},
            'perfused_sha256': sha(self.data[reader.NETBSD_PRIVATE + 'perfused']),
        }).encode()
        self.data.update(artwork())
        self.data[reader.NETBSD_NOTICE] = b'notice'
        for name, path in libraries.items():
            self.records.append({'file': str(Path(path).parent / name), 'bundled': False, 'dependencies': []})
        for name in ('LURKER-LICENSE', 'fonts/README.md', 'fonts/InterTight-OFL.txt', 'fonts/JetBrainsMono-OFL.txt',
                     'cryfs/LICENSE.txt', 'rust/test-1/LICENSE'):
            self.data[reader.LICENSES + name] = b'notice'
        self.rev = 'c' * 40

    def package(self, *, change=None, mutate=None, qualification=False):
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
        if qualification:
            engine['qualification_only'] = {'rename_variant': 'baseline'}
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

    def test_rejects_cryfs_qualification_build(self):
        with self.assertRaisesRegex(ValueError, 'NetBSD CryFS provenance'):
            reader.inspect_archive(self.package(qualification=True))

    def test_rejects_system_substitution_and_modified_private_libraries(self):
        dep = next(d for record in self.records if record['file'] == reader.CRYFS
                   for d in record['dependencies'] if d['name'] == 'librefuse.so.2')
        with patch.dict(dep, bundled=False, path='/usr/lib/librefuse.so.2.0'):
            with self.assertRaisesRegex(ValueError, 'private library binding'):
                reader.inspect_archive(self.package())
        self.data[reader.NETBSD_PRIVATE + 'librefuse.so.2'] += b'changed'
        with self.assertRaisesRegex(ValueError, 'provider differs'):
            reader.inspect_archive(self.package())

    def test_rejects_missing_sync_capability_or_patch(self):
        original = self.data[reader.NETBSD_PROVIDERS]
        record = json.loads(original)
        del record['features']['refuse_cryfs_sync_version']
        self.data[reader.NETBSD_PROVIDERS] = json.dumps(record).encode()
        with self.assertRaisesRegex(ValueError, "provider metadata"):
            reader.inspect_archive(self.package())
        self.data[reader.NETBSD_PROVIDERS] = original
        del self.data["share/lurker/sources/netbsd-fuse/cryfs-sync.patch"]
        with self.assertRaisesRegex(ValueError, "packaged sources"):
            reader.inspect_archive(self.package())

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

    identity = Identity('netbsd', 'NetBSD', 'amd64', '11.2', '', '', 1000, '/home/test', 'machine', 'boot', '/usr/pkg/bin/sudo')

    def test_admission_observes_native_runtime_and_keeps_both_releases(self):
        sudo = self.identity.sudo
        paths = {sudo: {'path': sudo, 'privileged_hash': True}}
        calls = []

        def query(directory, label, argv, **kwargs):
            calls.append(argv)
            answers = {'PKG_DBDIR': '/var/db/pkg', 'PKG_REFCOUNT_DBDIR': '/var/db/refcount', '-p': 'x86_64',
                       'sudo-1.9.17p1': 'sudo-1.9.17p1', sudo: 'sudo-1.9.17p1'}
            output = directory / label
            output.write_text('SHA256 (/usr/pkg/bin/sudo) = ' + 'a' * 64 if argv[0] == sudo else answers[argv[-1]])
            return {'exit': 0, 'stdout': {'path': str(output)}, 'stderr': {'bytes': 0}}

        with (patch.object(reader, 'native_query', query), patch.object(reader, 'verify_libraries'),
              patch.object(reader, 'root_path', lambda path, *args: path),
              patch.object(reader, 'dependency_paths', return_value=paths),
              patch.object(reader, 'sha256_file', return_value='d' * 64)):
            result = reader.inspect_package(self.package(), self.identity, self.fixture.root)
            native = result['native']
            self.assertEqual(native['source_commit'], self.rev)
            self.assertEqual(native['native']['paths'][sudo]['sha256'], 'a' * 64)
            self.assertEqual((native['release'], native['native']['release']), ('11.1', '11.2'))
            self.assertNotIn('/usr/sbin/pkg_create', [argv[0] for argv in calls])
            paths.clear()
            with self.assertRaisesRegex(ValueError, 'owner'):
                reader.inspect_package(self.package(), self.identity, self.fixture.root)

    def test_revision_absence_is_not_filled_from_the_assignment(self):
        self.rev = None
        with patch.object(reader, 'observe_context', return_value={}):
            result = reader.inspect_package(self.package(), self.identity, self.fixture.root, product_commit='f' * 40)
        self.assertIsNone(result['product_commit'])
        self.assertIsNone(result['native']['source_commit'])

    def test_bad_inputs_never_reach_native_probes(self):
        with patch.object(reader, 'observe_context') as observe:
            with self.assertRaisesRegex(ValueError, 'revision'):
                reader.inspect_package(self.package(), self.identity, self.fixture.root, product_commit='d' * 40)
            with self.assertRaises(ValueError):
                reader.inspect_package(self.package(mutate=lambda m: m.pop('files')), self.identity, self.fixture.root)
            path = self.package()
            path.write_bytes(path.read_bytes()[:-100])
            with self.assertRaises(ValueError):
                reader.inspect_package(path, self.identity, self.fixture.root)
            observe.assert_not_called()

    def test_external_library_contents_are_checked_without_execution(self):
        path = self.fixture.root / 'libtest.so.1'
        path.write_bytes(elf_fixture(('libc.so.12',)))
        manifest = {'native_dependencies': [
            {'file': 'bin/lurker', 'bundled': True, 'dependencies': [{'name': path.name, 'path': str(path)}]},
            {'file': str(path), 'bundled': False, 'dependencies': [{'name': 'libc.so.12', 'path': '/lib/libc.so.12'}]},
        ]}
        with patch.object(reader, 'root_path', Path):
            reader.verify_libraries(manifest)
            path.write_bytes(elf_fixture(('libother.so.0',)))
            with self.assertRaisesRegex(ValueError, 'dependency mismatch'):
                reader.verify_libraries(manifest)
