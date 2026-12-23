"""Exercise M06 dispatch with simulated private disks only."""

import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.macos.macos_device_refusal import MacDeviceRefusal, macos_device_policy_recipe, private_image_digest
from lurker_lab.suites.operations import execute_case


class MacDeviceRefusalControls(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.recipe = macos_device_policy_recipe()
        self.case = Mock(recipe=self.recipe, work=self.root, retained=[])
        self.case.private_terminal_operation.return_value = {
            'exit': 1, 'diagnostics': {'refused': True}, 'status': 'completed', 'protocol_valid': True,
            'argv': [], 'published_log': 'logs/test.txt', 'duration_ms': 1,
        }
        self.steps = []
        def check(label, value, **kwargs):
            expected = self.recipe['assertions'][len(self.steps)]
            self.assertEqual(label, expected['id'])
            self.steps.append(label)
            if value != expected['expected']:
                raise CaseFailed(label)

        self.case.check.side_effect = check
        self.lifecycle = fixture = object.__new__(MacDeviceRefusal)
        fixture.case, fixture.binary, fixture.inputs, fixture.environment = self.case, '/installed/lurker', object(), {}
        fixture.source = self.root / 'vault.dmg'
        fixture.source.write_bytes(b'original private image')
        fixture.source.chmod(0o600)
        fixture.source_identity = (fixture.source.stat().st_dev, fixture.source.stat().st_ino)
        fixture.mountpoint, fixture.package = str(self.root / 'mount'), {}
        fixture.partition = {'source': '/dev/disk77s2', 'whole': 'disk77', 'node': (1, 2, 4)}
        fixture.mounted = False

    def test_dispatch_requires_installed_candidate_and_original_lock(self):
        self.assertEqual(self.recipe['fixture'], 'private-virtual-gpt-partition')
        self.assertEqual(self.recipe['artifact_kind'], 'installed')
        self.assertEqual(self.recipe['requires'][0].split('/')[1], 'B05')
        context = {'identity': SimpleNamespace(host_id='macos'), 'inputs': object(), 'state': {}, 'lock': object()}
        with patch('lurker_lab.suites.operations.macos_device_policy') as run:
            execute_case(self.case, context)
        run.assert_called_once_with(self.case, context['inputs'], context['identity'], {}, context['lock'])

    def test_requests_only_target_the_confirmed_image_and_require_all_refusals(self):
        fixture = self.lifecycle
        self.steps = [item['id'] for item in self.recipe['assertions'][:3]]
        fixture.prepare_partition, fixture.verify, fixture.native = Mock(), Mock(return_value={}), Mock()
        with patch('lurker_lab.suites.macos.macos_device_refusal.macos_partition_node', return_value=(1, 2, 3)), \
             patch('lurker_lab.suites.macos.macos_device_refusal.installed_package_unchanged',
                   return_value={'bytes_match': True, 'admin_owned': True}):
            fixture.exercise(b'private')
        self.assertEqual(self.steps[-1], 'installed-source-unchanged')
        requests = self.case.private_terminal_operation.call_args_list
        self.assertTrue(all(request.args[5:7] == ([], []) for request in requests))
        prefix = ['/installed/lurker', 'create', '--method', 'apple']
        self.assertEqual([request.args[1] for request in requests],
                         [prefix + ['/dev/disk77s2'], prefix + ['--force', '/dev/disk77'],
                          prefix + ['--force', '/dev/disk77s2']])
        self.assertEqual([item.args[0] for item in fixture.verify.call_args_list],
                         ['no-force-before', 'no-force-after', 'whole-disk-before', 'whole-disk-after',
                          'before-readonly-mount', 'mounted-partition-before', 'mounted-partition-after'])

    def test_wrong_diagnostic_fails_despite_exit_one(self):
        self.steps = [item['id'] for item in self.recipe['assertions'][:4]]
        self.lifecycle.verify = Mock(return_value={})
        self.case.private_terminal_operation.return_value['diagnostics']['refused'] = False
        with self.assertRaisesRegex(CaseFailed, 'no-force-diagnostic'):
            self.lifecycle.refuse('no-force', b'private')

    def test_changed_owner_prevents_requests_and_cleanup(self):
        fixture = self.lifecycle
        fixture.verify = Mock(side_effect=ValueError('foreign carrier'))
        fixture.native = Mock()
        with self.assertRaisesRegex(ValueError, 'foreign carrier'):
            fixture.refuse('whole-disk', b'private')
        self.case.private_terminal_operation.assert_not_called()
        self.assertFalse(fixture.cleanup()['clean'])
        fixture.native.assert_not_called()

    def test_hash_is_bounded_and_rejects_replacement(self):
        fixture = self.lifecycle
        original = fixture.source.read_bytes()
        self.assertEqual(private_image_digest(fixture, 1024), hashlib.sha256(original).hexdigest())
        with self.assertRaises(ValueError):
            private_image_digest(fixture, 1)
        os.rename(fixture.source, self.root / 'original')
        fixture.source.write_bytes(original)
        fixture.source.chmod(0o600)
        with self.assertRaises(ValueError):
            private_image_digest(fixture, 1024)
