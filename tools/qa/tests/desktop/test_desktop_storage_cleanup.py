"""Script cleanup controls only; these checks do not qualify Lurker."""

from datetime import timedelta
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case, CaseFailed
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.desktop.desktop_storage_cleanup import cleanup_desktop_storage
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_storage_recipe


class DesktopStorageCleanupControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        recipe = desktop_storage_recipe('debian')
        planned = {'key': recipe['key'], 'recipe_sha256': hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   'assertions': [v['id'] for v in recipe['assertions']]}
        self.case = Case({'deadline': utc_text(utc_now() + timedelta(minutes=10))}, planned, recipe,
                         '1'*64, self.root / 'results', self.root / 'work')
        self.before = {'valid': True, 'mounts': [], 'devices': []}
        self.inventory = self.enterContext(patch('lurker_lab.suites.desktop.desktop_storage_cleanup.capture_storage',
                                                 return_value=(None, self.before)))
        source = self.root / 'source'
        source.mkdir()
        self.fixture = SimpleNamespace(transaction='a'*32, uncertain=False, claim={'source_parent': str(source)},
                                       state={'status': 'closed', 'next_phase': 3})
        def native(action, **kwargs):
            if action.startswith('observe-close-'):
                self.fixture.state = {'status': 'closed', 'next_phase': 1}
            elif action == 'retire':
                self.fixture.state = {'status': 'retired', 'next_phase': self.fixture.state['next_phase']}
            elif action != 'verify-closed':
                raise AssertionError('unexpected cleanup action')
            return {'state': dict(self.fixture.state)}
        self.fixture.call = Mock(side_effect=native)

    def cleanup(self, closed=True):
        return cleanup_desktop_storage(self.case, None, SimpleNamespace(system="Linux"), {}, self.fixture, self.before, closed)

    def test_closed_fixture_is_verified_then_retired_once(self):
        self.assertTrue(self.cleanup()['clean'])
        self.assertEqual(self.fixture.call.call_args_list, [call('verify-closed', cleanup=True), call('retire', cleanup=True)])
        with self.assertRaises(ValueError):
            self.cleanup()

    def test_failed_first_comparison_is_preserved_during_retirement(self):
        with self.assertRaises(CaseFailed):
            self.case.check('installed-artifact-match', False)
        original = list(self.case.steps)
        self.assertTrue(self.cleanup()['clean'])
        self.assertEqual((self.case.status, self.case.steps), ('FAIL', original))

    def refused(self, closed=True):
        self.assertFalse(self.cleanup(closed)['clean'])
        self.assertEqual(self.case.cleanup, 'retained')
        self.fixture.call.assert_not_called()
        self.inventory.assert_not_called()

    def test_only_native_proof_can_accept_new_idle_loop_devices(self):
        after = self.before | {'devices': [{'name': 'loop7'}]}
        self.inventory.return_value = (None, after)
        with patch('lurker_lab.suites.storage.storage_inventory.linux_storage_restored', return_value=True) as proof:
            self.assertTrue(self.cleanup()['clean'])
            proof.assert_called_once_with(self.before, after)

    def test_live_display_prevents_native_dispatch(self):
        self.refused(False)

    def test_pending_process_prevents_native_dispatch(self):
        self.case.retained.append({'kind': 'process', 'pid': 2001, 'reason': 'timeout'})
        self.refused()

    def test_uncertain_fixture_prevents_native_dispatch(self):
        self.fixture.uncertain = True
        self.refused()

    def test_late_original_close_is_observed_without_replaying_any_product_action(self):
        self.fixture.state = {'status': 'open', 'next_phase': 0}
        self.assertTrue(self.cleanup()['clean'])
        self.assertEqual(self.fixture.call.call_args_list,
                         [call('observe-close-write', cleanup=True), call('verify-closed', cleanup=True), call('retire', cleanup=True)])

    def test_empty_prepared_fixture_can_retire_before_display_start(self):
        self.fixture.state = {'status': 'prepared', 'next_phase': 0}
        self.assertTrue(self.cleanup()['clean'])
        self.fixture.call.assert_called_once_with('retire', cleanup=True)

    def test_unbound_image_is_retained(self):
        self.fixture.state = {'status': 'prepared', 'next_phase': 0}
        (Path(self.fixture.claim['source_parent']) / 'image').write_bytes(b'original unknown source')
        self.assertFalse(self.cleanup()['clean'])
        self.fixture.call.assert_not_called()
        self.inventory.assert_not_called()

    def test_native_refusal_retains_ownership(self):
        self.fixture.call.side_effect = ValueError('refused')
        self.assertFalse(self.cleanup()['clean'])
        self.inventory.assert_not_called()

    def test_changed_inventory_retains_ownership_after_retirement(self):
        self.fixture.call.side_effect = None
        self.fixture.call.return_value = {'state': {'status': 'retired'}}
        self.inventory.return_value = (None, {'valid': True, 'mounts': ['new'], 'devices': []})
        facts = self.cleanup()
        self.assertTrue(facts['retired'])
        self.assertFalse(facts['inventory_restored'])
        self.assertEqual(self.case.cleanup, 'retained')
