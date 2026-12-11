import json
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.linux_create_mismatch import linux_create_mismatch
from lurker_lab.suites.x11_input_owner import DesktopInputUnavailable


def state(confirmation, enabled=False):
    return {'light_palette': True, 'create_enabled': enabled, 'create_disabled': not enabled,
            'confirmation': confirmation}


class InputControl:
    def __init__(self, *, incorrect=False, create=None):
        self.requests = []
        self.last = None
        self.samples = ([state('matches', True)] * 100 if incorrect else
                        [value for value in (state('empty'), state('mismatch'), state('matches', True),
                                             state('mismatch'), state('mismatch')) for _ in range(2)])
        self.create = create

    def linux_create_state(self):
        self.last = self.samples.pop(0)
        return self.last.copy()

    netbsd_create_state = linux_create_state

    def dispatch(self, request):
        self.requests.append(request.copy())
        if request['action'] == 'click' and (request['x'], request['y']) == (1090, 788):
            if self.last['create_enabled']:
                raise AssertionError('Create cannot be clicked while enabled')
            if self.create:
                self.create()


class LinuxCreateMismatchScriptTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / 'empty-target'

    def test_fixed_flow_calibrates_both_states_and_clicks_only_after_restoring_mismatch(self):
        owner = InputControl()
        facts = linux_create_mismatch(owner, self.target, step_timeout=0.5)
        self.assertEqual([value['phase'] for value in facts['phases']],
                         ['initial-empty', 'unequal-confirmation', 'equal-confirmation-control', 'unequal-restored', 'create-refused'])
        self.assertTrue(facts['target_directory_unchanged'])
        self.assertEqual(facts['helper_action_absence'], 'unverified')
        self.assertEqual(facts['cancellation'], 'normal-window-close-required')
        self.assertEqual(len([value for value in owner.requests if value['action'] == 'click'
                             and (value['x'], value['y']) == (1090, 788)]), 1)
        published = json.dumps(facts).encode()
        texts = [value['text'] for value in owner.requests if value['action'] == 'text']
        self.assertFalse(any(value in published or value.hex().encode() in published for value in texts))
        self.assertEqual(list(self.target.iterdir()), [])

    def test_netbsd_cgd_form_uses_its_native_fields_without_scrolling(self):
        owner = InputControl()
        result = linux_create_mismatch(owner, self.target, step_timeout=0.5, system='NetBSD')
        self.assertTrue(result['target_directory_unchanged'])
        actions = [value['action'] for value in owner.requests]
        self.assertEqual(len(actions), 19)
        self.assertNotIn('scroll', actions)
        self.assertEqual([value['y'] for value in owner.requests if value['action'] == 'click'],
                         [357, 442, 644, 721, 721, 721, 788])
        self.assertIn(b'refused.cgd', [value['text'] for value in owner.requests if value['action'] == 'text'])

    def test_incorrect_initial_controls_prevent_any_typed_input_or_button_click(self):
        owner = InputControl(incorrect=True)
        with self.assertRaisesRegex(DesktopInputUnavailable, 'controls-did-not-settle'):
            linux_create_mismatch(owner, self.target, step_timeout=0.1)
        self.assertEqual(owner.requests, [])

    def test_existing_target_content_is_refused_before_any_input(self):
        self.target.mkdir(mode=0o700)
        (self.target / 'original').write_bytes(b'preserve original')
        owner = InputControl()
        with self.assertRaisesRegex(DesktopInputUnavailable, 'private-target-unavailable'):
            linux_create_mismatch(owner, self.target)
        self.assertEqual(owner.requests, [])
        self.assertEqual((self.target / 'original').read_bytes(), b'preserve original')

    def test_new_target_content_after_disabled_click_cannot_pass(self):
        owner = InputControl(create=lambda: (self.target / 'unexpected').touch())
        with self.assertRaisesRegex(DesktopInputUnavailable, 'target-directory-changed'):
            linux_create_mismatch(owner, self.target, step_timeout=0.5)
