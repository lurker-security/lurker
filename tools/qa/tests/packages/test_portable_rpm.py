import hashlib
import io
import json
from pathlib import Path
import stat
import struct
from tempfile import TemporaryDirectory
import unittest

from packages import test_linux_luks as luks
from unittest.mock import patch

from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.packages import portable_rpm as rpm, portable_rpm_payload as payload
from packages.test_cpio import archive
from packages.test_rpm_headers import header


COMMIT = 'a' * 40
ASSETS = {name: hashlib.sha256(name.encode()).hexdigest() for name in payload.ASSETS}


def fixture(commit=COMMIT):
    items, files, inventory, binaries = [], {}, {}, []

    def add(name, data, executable=False):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        items.append((name, stat.S_IFREG | (0o755 if executable else 0o644), data, {}))
        files[name] = {'sha256': hashlib.sha256(data).hexdigest(), 'executable': executable}
        if name.startswith(payload.PREFIX):
            inventory[name[len(payload.PREFIX):]] = files[name]

    for name in ASSETS:
        add(name, name.encode())
    for name in ('lurker', 'lurker-desktop'):
        target = '../lib/lurker/bin/' + name
        items.append(('usr/bin/' + name, stat.S_IFLNK | 0o777, target.encode(), {}))
        files['usr/bin/' + name] = {'symlink': target}

    elf = bytearray(64)
    elf[:7] = b'\x7fELF\x02\x01\x01'
    elf[16:21] = b'\x03\x00>\x00\x01'
    elf[52] = 64
    for name in sorted(payload.EXECUTABLES):
        if name == payload.JAVA + 'lurker-cryptomator':
            add(payload.PREFIX + name, b'#!/bin/sh\n', True)
        else:
            add(payload.PREFIX + name, bytes(elf), True)
            binaries.append({'file': name, 'bundled': True, 'dependencies': [
                {'name': 'libc.so.6', 'bundled': False, 'path': '/usr/lib64/libc.so.6',
                 'required_versions': ['GLIBC_2.9', 'GLIBC_2.39'], 'sha256': 'b' * 64}]})
    for name, data in luks.components(hashlib.sha256(elf).hexdigest()).items():
        add(payload.PREFIX + name, data)
    add(payload.PREFIX + payload.ENGINES + 'private-libraries.json', {'files': {}})
    add(payload.PREFIX + payload.VERA + 'artifact-manifest.json', {
        'source_commit': commit, 'backend': 'veracrypt-userspace', 'architecture': 'x86_64', 'os': 'Linux',
        'files': {name: inventory[payload.ENGINES + name] for name in
                  ('lurker-veracrypt', 'lurker-veracrypt-create', 'private-libraries.json')}})
    add(payload.PREFIX + payload.JAVA + 'manifest.json', {
        'backend': 'cryptomator', 'architecture': 'x86_64', 'os': 'Linux',
        'files': {name[len(payload.JAVA):]: value['sha256'] for name, value in inventory.items()
                  if name.startswith(payload.JAVA)}})
    for backend in ('cryfs', 'gocryptfs'):
        add(payload.PREFIX + 'share/lurker/provenance/' + backend + '.json',
            {'backend': backend, 'sha256': inventory[payload.ENGINES + backend]['sha256']})
    add(payload.PREFIX + payload.RUST_LICENSES + 'packages.json',
        {'source_commit': commit, 'products': payload.PRODUCTS, 'packages': ['example']})
    add(payload.PREFIX + 'share/lurker/provenance/rust-binaries.json',
        {'source_commit': commit, 'backend': 'binaries',
         'files': {p: inventory['bin/' + p] for p in payload.PRODUCTS},
         'rust_notices': {'files': {'packages.json': inventory[payload.RUST_LICENSES + 'packages.json']}}})
    add(payload.PREFIX + payload.MANIFEST,
        {'schema': 1, 'source_commit': commit, 'os': 'Linux', 'architecture': 'x86_64',
         'desktop_runtime': True, 'selected_backends': sorted(payload.BACKENDS),
         'bundled_artifacts': luks.ARTIFACTS, 'native_dependencies': binaries, 'files': inventory})
    return archive(items), files


@patch.object(payload, 'ASSETS', ASSETS)
class PayloadTests(unittest.TestCase):
    def test_complete_inventory_and_revision_from_bytes(self):
        for commit in (COMMIT, None):
            data, files = fixture(commit)
            actual, floor, revision = payload.inspect_payload(io.BytesIO(data), COMMIT)
            self.assertEqual(actual['files'], files)
            self.assertEqual((floor, revision), ('2.39', commit))

    def test_corrupt_incomplete_and_unsafe_inputs(self):
        data, _ = fixture()
        for changed in (data[:100], data.replace(b'\x7fELF', b'xELF', 1),
                        data.replace(b'../lib/lurker/bin/lurker', b'../../etc/passwd'.ljust(24)),
                        data.replace(b'/usr/lib64/libc.so.6', b'/tmp/foo99/libc.so.6'),
                        data.replace(b'GLIBC_2.', b'OTHER_2.'),
                        data.replace(b'"cryptomator"', b'"no_component"'),
                        data.replace(b'"Linux"', b'"other"'), data + b'extra'):
            with self.subTest(changed=hashlib.sha256(changed).hexdigest()), self.assertRaises(ValueError):
                payload.inspect_payload(io.BytesIO(changed))
        with self.assertRaisesRegex(ValueError, 'revision'):
            payload.inspect_payload(io.BytesIO(data), 'b' * 40)


def envelope(body):
    def section(tags):
        index, store = b'', b''
        for tag, kind, data in tags:
            index += struct.pack('>IIII', tag, kind, len(store), 1)
            store += data
        return b'\x8e\xad\xe8\x01' + bytes(4) + struct.pack('>II', len(tags), len(store)) + index + store

    def digest(data):
        return hashlib.sha256(data).hexdigest().encode() + b'\0'

    metadata = section([(5092, 8, digest(body)), (5093, 4, struct.pack('>I', 8))])
    signatures = section([(273, 6, digest(metadata))])
    return b'\xed\xab\xee\xdb' + bytes(92) + signatures + bytes(-len(signatures) % 8) + metadata + body


@patch.object(payload, 'ASSETS', ASSETS)
class NativeReaderTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.package = self.root / 'renamed.rpm'
        self.package.write_bytes(envelope(b'compressed'))
        body, self.files = fixture()
        policy = 'false\n' * len(rpm.POLICY_TAGS)
        policy += '"lurker"\t"0.1.0-1"\t8\n"lurker(x86-64)"\t"0.1.0-1"\t8\n'
        self.outputs = {'headers': header(self.files).encode(), 'payload': body, 'policy': policy.encode(),
                        'installed-runtime': b'glibc\ti686\t2.44\nglibc\tx86_64\t2.39\n'}
        self.commands = []
        self.select('fedora', 'fedora')

    def select(self, host, distribution):
        self.identity = Identity(host, 'Linux', 'x86_64', '6.1', distribution, '', 1000, '/home/test', 'host', 'boot', 'sudo')
        rows = [[name, '', 0] for name in sorted(rpm.DEPENDENCIES[distribution])] + [['glibc', '2.39', 12]]
        self.outputs['dependencies'] = '\n'.join('\t'.join(map(json.dumps, row)) for row in rows).encode()

    def query(self, scratch, label, argv, **kwargs):
        self.commands.append(argv)
        output = scratch / label
        output.write_bytes(self.outputs[label])
        return {'exit': 0, 'stderr': {'bytes': 0}, 'stdout': {'path': output}}

    def inspect(self):
        with (patch.object(rpm, 'native_query', self.query), patch.object(rpm, 'administrator_file'),
              patch.object(rpm.platform, 'system', return_value='Linux'),
              patch.object(rpm.platform, 'machine', return_value='x86_64'),
              patch.object(rpm.platform, 'freedesktop_os_release', return_value={'ID': self.identity.distribution})):
            return rpm.inspect_package(self.package, self.identity, self.root)

    def test_file_only_inspection_for_each_distribution(self):
        for host, distribution in [('fedora', 'fedora'), ('opensuse', 'opensuse-leap')]:
            self.select(host, distribution)
            self.assertEqual(self.inspect(), {'version': '0.1.0', 'product_commit': COMMIT, 'files': self.files,
                             'native': {'architecture': 'x86_64', 'distribution': distribution, 'glibc_floor': '2.39'}})
            self.assertIn('glibc', self.commands[-1])
            self.assertNotIn('glibc >= 2.39', self.commands[-1])
            self.assertTrue(rpm.DEPENDENCIES[distribution] <= set(self.commands[-1]))
            self.assertTrue(all('-qp' in cmd or '--whatprovides' in cmd or cmd[0] == rpm.RPM2CPIO
                                for cmd in self.commands))

    def test_glibc_floor_requires_the_native_version_on_multilib_hosts(self):
        for host, distribution in [('fedora', 'fedora'), ('opensuse', 'opensuse-leap')]:
            self.select(host, distribution)
            for native in (b'', b'glibc\tx86_64\t2.9\n', b'glibc\tx86_64\tunknown\n'):
                with self.subTest(host=host, native=native), self.assertRaisesRegex(ValueError, 'glibc'):
                    self.outputs['installed-runtime'] = native + b'glibc\ti686\t2.44\n'
                    self.inspect()
            self.outputs['installed-runtime'] = b'glibc\tx86_64\t2.44\nglibc\ti686\t2.9\n'
            self.assertEqual(self.inspect()['native']['glibc_floor'], '2.39')

    def test_corrupt_header_payload_and_non_rpm_are_rejected_before_queries(self):
        data = self.package.read_bytes()
        for changed in (b'text', data[:120], data[:-12] + b'X' + data[-11:], data + b'!'):
            self.package.write_bytes(changed)
            with self.assertRaises(ValueError):
                self.inspect()
        self.assertEqual(self.commands, [])

    def test_mismatched_host_policy_runtime_and_header(self):
        for key, old, new in [('headers', b'x86_64', b'aarch64'), ('headers', b'false', b'true'),
                              ('dependencies', b'2.39', b'2.29'), ('policy', b'false', b'true'),
                              ('policy', b'lurker', b'elsewhere')]:
            with self.subTest(key=key), patch.dict(self.outputs, {key: self.outputs[key].replace(old, new, 1)}):
                with self.assertRaises(ValueError):
                    self.inspect()
        self.select('opensuse', 'fedora')
        with self.assertRaisesRegex(ValueError, 'worker'):
            self.inspect()
