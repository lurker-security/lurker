"""Exercise the Mac R08 refusal with an inert CLI and a private miniature image."""

import hashlib
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos.macos_keyfile_case import MacVeraCryptKeyfile, PAYLOAD, macos_keyfile_recipe
import test_workspace


class MacKeyfileControls(unittest.TestCase):
    def run_variant(self, fault=None):
        fixture = test_workspace.WorkspaceAdapterTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        case = fixture.case('E01', lambda recipe: recipe.update(macos_keyfile_recipe(True)), host='macos')
        case.check('installed-artifact-match', True)
        case.check('native-inventory-readable', True)
        lifecycle = object.__new__(MacVeraCryptKeyfile)
        lifecycle.case, lifecycle.inputs, lifecycle.environment = case, fixture.inputs, {}
        lifecycle.binary, lifecycle.backend = '/installed/lurker', 'veracrypt'
        lifecycle.source = case.work / 'payload/vault.hc'
        lifecycle.mountpoint = str(lifecycle.source.with_name('mount'))
        lifecycle.detached = Mock(side_effect=lambda label: fault != 'attached' or label != 'refusal-closed')
        lifecycle.listing = Mock(return_value=[])
        lifecycle.observe = Mock(return_value={'device': 'disk1'})
        case.command = lambda label, *args: case.check(label, 0)
        calls = []

        def private(label, argv, *args, **options):
            key = Path(argv[argv.index('--key-file') + 1])
            calls.append((label, key.name))
            if label == 'create':
                lifecycle.source.write_bytes(b'private image')
                lifecycle.source.chmod(0o600)
            reject = label == 'changed-keyfile'
            if reject:
                original = key.with_name('original.bin').read_bytes()
                self.assertTrue(original.startswith(b'\x00\n'))
                self.assertEqual(key.read_bytes(), b'\x01' + original[1:])
                if fault in ('ctime', 'mtime'):
                    info = lifecycle.source.stat()
                    delta = int(fault == 'mtime') * 10**9
                    os.utime(lifecycle.source, ns=(info.st_atime_ns, info.st_mtime_ns + delta))
                if fault == 'changed':
                    lifecycle.source.write_bytes(b'altered image')
                if fault == 'plaintext':
                    (Path(lifecycle.mountpoint) / 'unexpected').touch()
            return dict(protocol_valid=True, status='completed', exit=int(reject and fault != 'accepted'),
                        diagnostics={'no-key': reject and fault != 'diagnostic'}, argv=argv, duration_ms=0, published_log=None)

        case.private_operation = private
        with (patch('lurker_lab.suites.macos.macos_keyfile_case.VERACRYPT_FILE_BYTES', len(b'private image')),
              patch('lurker_lab.suites.macos.macos_keyfile_case.exfat_payload', return_value=hashlib.sha256(PAYLOAD).hexdigest())):
            result = case.run(lambda item: (lifecycle.exercise(None), item.check('cleanup-complete', True)))
        return result, calls

    def test_refusal_between_clone_opens_and_exact_payload_recovery(self):
        result, calls = self.run_variant()
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(calls, [('create', 'original.bin'), ('open', 'clone.bin'),
                                 ('changed-keyfile', 'changed.bin'), ('reopen', 'clone.bin')])

    def test_preserved_mtime_allows_a_status_change_but_modified_content_time_fails(self):
        result, _ = self.run_variant('ctime')
        self.assertEqual(result['status'], 'PASS')
        result, _ = self.run_variant('mtime')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'changed-keyfile-ciphertext-stable'))

    def test_rejects_wrong_diagnostic_success_attached_storage_and_changed_inputs(self):
        for fault, assertion in [('diagnostic', 'refused'), ('accepted', 'refused'), ('attached', 'no-mount'),
                                 ('plaintext', 'no-mount'), ('changed', 'ciphertext-stable')]:
            with self.subTest(fault=fault):
                result, calls = self.run_variant(fault)
                self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'changed-keyfile-' + assertion))
                self.assertEqual(calls[-1], ('changed-keyfile', 'changed.bin'))
