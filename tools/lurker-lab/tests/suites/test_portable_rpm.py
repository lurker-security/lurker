import hashlib
import io
import json
import stat
import unittest
from unittest.mock import patch

from lurker_lab.suites import portable_rpm_payload as payload
from test_cpio import archive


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
         'native_dependencies': binaries, 'files': inventory})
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
