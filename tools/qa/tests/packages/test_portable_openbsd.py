import base64
import hashlib
import json
import struct
import unittest
from unittest.mock import patch

from packages.test_desktop_assets import artwork
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.packages import portable_openbsd as reader
from packages.test_elf_libraries import elf_fixture
from openbsd import test_openbsd_package as archives


COMMIT = 'c' * 40
HOST = Identity('openbsd', 'OpenBSD', 'amd64', '8.0', '', '', 1000, '/home/test', 'a' * 64, '1', '/usr/local/bin/sudo')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def executable():
    data = bytearray(elf_fixture(('libfuse.so.4.0',), None))
    data[7] = 12
    struct.pack_into('<H', data, 56, 3)
    loader = reader.LOADER.encode() + b'\0'
    struct.pack_into('<IIQQQQQQ', data, 176, 3, 4, 0x200, 0, 0, len(loader), len(loader), 1)
    data[0x200:0x200 + len(loader)] = loader
    return bytes(data)


class PortableOpenBSD(unittest.TestCase):
    def setUp(self):
        self.fixture = archives.OpenbsdArchiveControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.scratch = self.fixture.root / 'observations'
        self.scratch.mkdir(mode=0o700)
        for name, value in (('system', 'OpenBSD'), ('release', '8.0'), ('machine', 'amd64')):
            self.enterContext(patch.object(reader.platform, name, return_value=value))
        self.enterContext(patch.object(reader, 'root_path'))
        native = {'architecture': 'amd64', 'release': '8.0', 'dependencies': self.fixture.dependencies,
                  'wantlibs': self.fixture.wantlibs}
        self.observe = self.enterContext(patch.object(reader, 'observe_inputs', return_value=native))

    def package(self, change=None, alter_archive=None):
        binary = executable()
        licenses = 'share/lurker/licenses/'
        payload = {name: binary for name in reader.EXECUTABLES}
        payload.update(artwork())
        for name in ('LURKER-LICENSE', 'fonts/InterTight-OFL.txt', 'fonts/JetBrainsMono-OFL.txt',
                     'fonts/README.md', 'cryfs/LICENSE.txt', 'veracrypt-bsd/VeraCrypt.txt',
                     'veracrypt-bsd/wxWidgets.txt', 'veracrypt-bsd/wxWidgets-LGPL.txt'):
            payload[licenses + name] = b'notice'
        notices = {'products': reader.PRODUCTS, 'packages': ['dependency'], 'source_commit': COMMIT}
        payload[reader.NOTICES] = json.dumps(notices).encode()
        rust = {'source_commit': COMMIT, 'backend': 'binaries', 'os': 'OpenBSD', 'architecture': 'amd64',
                'files': {p: {'sha256': sha(binary)} for p in reader.PRODUCTS},
                'rust_notices': {'files': {'packages.json': {'sha256': sha(payload[reader.NOTICES]), 'executable': False}}}}
        fuse = {'api': 'fuse2', 'library': 'libfuse.so.4.0', 'path': '/usr/lib/libfuse.so.4.0', 'sha256': 'a' * 64}
        cryfs = {'backend': 'cryfs', 'host_fuse': fuse, 'sha256': sha(binary), 'license_files': {'LICENSE.txt': sha(b'notice')},
                 'native_build': {'privilege': 'root', 'fuse_provider': 'OpenBSD base FUSE'},
                 'runtime': {'privilege': 'root', 'source_kind': 'directory', 'native_unveil_protocol': 1}}
        vera = {'backend': 'veracrypt', 'platform': 'OpenBSD', 'architecture': 'amd64', 'binary_sha256': sha(binary),
                'host_fuse': fuse, 'files': {'licenses/' + name: sha(b'notice') for name in
                                             ('VeraCrypt.txt', 'wxWidgets.txt', 'wxWidgets-LGPL.txt')}}
        for name, record in ((reader.RUST, rust), (reader.CRYFS, cryfs), (reader.VERACRYPT, vera)):
            payload[name] = json.dumps(record).encode()
        libraries = [{'name': name, 'path': path, 'sha256': 'a' * 64, 'bundled': False} for name, path in
                     [(reader.LOADER, reader.LOADER), ('libfuse.so.4.0', '/usr/lib/libfuse.so.4.0')]]
        binaries = [{'file': name, 'bundled': True, 'dependencies': libraries} for name in sorted(reader.EXECUTABLES)]
        binaries.extend({'file': item['path'], 'bundled': False, 'dependencies': []} for item in libraries)
        manifest = {'schema': 1, 'source_commit': COMMIT, 'os': 'OpenBSD', 'architecture': 'amd64',
                    'desktop_runtime': {'renderer': 'software'}, 'native_dependencies': binaries,
                    'host_fuse': dict.fromkeys(('cryfs', 'veracrypt-bsd'),
                                               fuse | {'resolved_path': fuse['path'], 'build_sha256': fuse['sha256']}),
                    'host_tools': {name: '/sbin/' + name for name in ('bioctl', 'disklabel', 'mount', 'newfs', 'umount', 'vnconfig')}
                                  | {path.rsplit('/', 1)[1]: path for path in reader.BSD_FILESYSTEM_TOOLS['OpenBSD']},
                    'selected_backends': ['cryfs', 'raid1c', 'softraid', 'veracrypt'],
                    'bundled_artifacts': ['cryfs', 'veracrypt-bsd']}
        if change:
            change(manifest, payload)
        files = {name: {'sha256': sha(data), 'executable': name in reader.EXECUTABLES} for name, data in payload.items()}
        payload[reader.MANIFEST] = json.dumps(manifest | {'files': files}).encode()
        self.fixture.contents = {'usr/local/' + name: data for name, data in payload.items()}
        self.fixture.files = {name: {'sha256': sha(data), 'executable': name.removeprefix('usr/local/') in reader.EXECUTABLES}
                              for name, data in self.fixture.contents.items()}
        lines = self.fixture.plist.splitlines()[:12]
        for name, data in sorted(payload.items()):
            lines += [name.encode(), b'@sha ' + base64.b64encode(hashlib.sha256(data).digest()),
                      f'@size {len(data)}'.encode(), b'@ts 1']
        self.fixture.plist = b'\n'.join(lines) + b'\n'
        return self.fixture.archive(alter_archive)

    def test_admit_file_alone_and_recover_installer_packet(self):
        package = self.package().rename(self.fixture.root / 'moved.tgz')
        record = reader.inspect_package(package, HOST, self.scratch)
        self.assertEqual(record['files'], self.fixture.files)
        self.assertEqual(record['version'], '0.1.0')
        self.assertEqual(record['product_commit'], COMMIT)
        self.assertEqual(record['native']['source_commit'], COMMIT)
        self.assertEqual(record['native']['native'], self.observe.return_value)
        self.assertEqual(record['native']['dependencies'], self.fixture.dependencies)
        self.assertEqual(record['native']['wantlibs'], self.fixture.wantlibs)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_untrusted_inventory_rejected_before_probes(self):
        for change in (lambda m, p: m.update(architecture='arm64'),
                       lambda m, p: m['host_fuse']['cryfs'].update(api='fuse3'),
                       lambda m, p: m['host_tools'].update(mount='/tmp/mount'),
                       lambda m, p: m['native_dependencies'][0]['dependencies'][0].update(path='/etc/passwd'),
                       lambda m, p: m['native_dependencies'][0]['dependencies'].pop(),
                       lambda m, p: p.update({'bin/lurker': b'not ELF'}),
                       lambda m, p: p.pop(reader.CRYFS_BIN),
                       lambda m, p: p.update({'share/lurker/unrelated': b'surprise'}),
                       lambda m, p: p.update({reader.RUST: b'{"a":1,"a":2}'}),
                       lambda m, p: p.update({reader.CRYFS: p[reader.CRYFS].replace(b'root', b'user')})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                reader.inspect_package(self.package(change), HOST, self.scratch)
        self.observe.assert_not_called()

    def test_invalid_permissions_hidden_archive_and_revision_mismatch(self):
        bad = self.package(alter_archive=lambda entries: setattr(entries['bin/lurker'][0], 'mode', 0o4555))
        with self.assertRaisesRegex(ValueError, 'mode'):
            reader.inspect_package(bad, HOST, self.scratch)
        package = self.package()
        with self.assertRaisesRegex(ValueError, 'source revision'):
            reader.inspect_package(package, HOST, self.scratch, product_commit='a' * 40)
        with package.open('ab') as stream:
            stream.write(b'hidden')
        with self.assertRaises(ValueError):
            reader.inspect_package(package, HOST, self.scratch)
        self.observe.assert_not_called()

    def test_incompatible_native_context(self):
        self.observe.return_value['wantlibs'] = []
        with self.assertRaisesRegex(ValueError, 'shared libraries'):
            reader.inspect_package(self.package(), HOST, self.scratch)

    def test_only_named_boot_libraries_can_use_a_relink_record(self):
        from lurker_lab.common.recipes import openbsd_inputs

        local = "/usr/local/lib/libc.so.1.0"
        deps = [dict(bundled=False, name=path, path=path, sha256="a" * 64) for path in (reader.LOADER, local)]
        manifest = dict(os="OpenBSD", native_dependencies=[dict(dependencies=deps)], host_tools={})
        with (patch.object(openbsd_inputs, "DISPLAY", ()),
              patch.object(openbsd_inputs, "administrator_file", side_effect=lambda p, d: (p, "b" * 64)) as check):
            openbsd_inputs.dependency_paths(manifest)
            self.assertEqual(check.call_args_list[0].args, (reader.LOADER, "a" * 64))
            check.reset_mock()
            openbsd_inputs.dependency_paths(manifest, relink_paths=(reader.LOADER, local))
            self.assertEqual(check.call_args_list[0].args, (reader.LOADER, None))
            self.assertEqual(check.call_args_list[1].args, (local, "a" * 64))

    def test_relink_receipt_is_bound_to_the_package_and_the_original_machine(self):
        from lurker_lab.suites.openbsd.relink import release_inputs
        from release_fixture import BUILD

        record = self.fixture.root / BUILD / "hosts/openbsd"
        name = "logs/b05-openbsd-relink-inputs.txt"
        log = record / name
        log.parent.mkdir(parents=True)
        package = {"sha256": "a" * 64}
        archives = {reader.LOADER: {"path": "/usr/share/relink/usr/libexec/ld.so.a", "sha256": "b" * 64}}
        raw = json.dumps(archives).encode()
        log.write_bytes(raw)
        proof = dict(bytes=len(raw), sha256=sha(raw), path=name)
        receipt = dict(operation=BUILD, host="openbsd", status="PASS", package=package,
                       identity=dict(machine=HOST.machine, release=HOST.release, system="OpenBSD"),
                       stages=[dict(stage="B05", status="PASS", logs=[proof])])
        (record / "collected.json").write_text(json.dumps(receipt))
        relink = release_inputs(self.fixture.root, BUILD, package)
        self.assertEqual(relink["archives"], archives)
        self.assertIsNone(release_inputs(self.fixture.root, BUILD, {"sha256": "c" * 64}))
        log.write_bytes(raw.replace(b"b" * 64, b"e" * 64))
        self.assertIsNone(release_inputs(self.fixture.root, BUILD, package))
        path = self.package()
        for record in (None, relink | {"machine": "d" * 64}, relink | {"release": "7.9"}):
            reader.inspect_package(path, HOST, self.scratch, relink=record)
            self.assertIsNone(self.observe.call_args.kwargs["recorded_relink"])

    def test_native_observer_checks_exact_owner_and_records_relink_input(self):
        from lurker_lab.common.recipes import openbsd_inputs

        self.observe.side_effect = openbsd_inputs.observe_inputs
        source = openbsd_inputs.administrator_relink_sources()
        self.enterContext(patch.object(openbsd_inputs, "administrator_relink_sources", return_value=source))
        pkgpath, (_, owner) = next(iter(self.fixture.dependencies.items()))
        paths = {path: {'path': path, 'sha256': 'a' * 64} for path in (reader.LOADER, HOST.sudo)}
        relink = {reader.LOADER: {'path': '/usr/share/relink/usr/libexec/ld.so.a', 'sha256': 'b' * 64}}
        self.enterContext(patch.object(openbsd_inputs, 'native_toolchain', return_value={'files': {}, 'directories': []}))
        self.enterContext(patch.object(openbsd_inputs, 'root_path', return_value='/var/db/pkg'))
        self.enterContext(patch.object(openbsd_inputs, 'dependency_paths', return_value=(paths, self.fixture.wantlibs)))
        self.enterContext(patch.object(openbsd_inputs, 'administrator_python', return_value='/usr/local/bin/python3.12'))

        def query(scratch, label, argv, timeout, limit):
            if argv[0] == HOST.sudo:
                self.assertEqual(argv[1:8], ['-n', '--', '/usr/local/bin/python3.12', '-I', '-S', '-B', '-c'])
                self.assertEqual(argv[9:], [reader.LOADER])
                value = json.dumps(relink)
            else:
                self.assertEqual(argv[:2], ['/usr/sbin/pkg_info', '-q'])
                value = {('-P', owner): pkgpath, ('-E', HOST.sudo): owner}[tuple(argv[2:])]
            output = scratch / label
            output.write_text(value + '\n')
            return {'exit': 0, 'stdout': {'path': str(output)}, 'stderr': {'bytes': 0}}

        proof = dict(machine=HOST.machine, release=HOST.release, archives=relink)
        path = self.package()
        with patch.object(reader, 'native_query', side_effect=query):
            record = reader.inspect_package(path, HOST, self.scratch, relink=proof)
            mismatch = {reader.LOADER: relink[reader.LOADER] | {"sha256": "f" * 64}}
            with self.assertRaisesRegex(ValueError, "relink inputs differ"):
                reader.inspect_package(path, HOST, self.scratch, relink=proof | {"archives": mismatch})
        native = record['native']['native']
        self.assertEqual(native['relink'], relink)
        self.assertEqual(native['paths'][HOST.sudo]['owner'], owner)
        self.assertEqual(native, json.loads((self.scratch / 'native-openbsd-inputs.json').read_bytes()))
