import json
from pathlib import Path
import tempfile
import time
import unittest

from lurker_lab.suites.linux.linux_create_mismatch import linux_create_mismatch
from lurker_lab.suites.desktop.x11_input_owner import DesktopInputUnavailable


class InputControl:
    def __init__(self, *, incorrect=False, create=None, ignore=None):
        self.requests, self.fields, self.point = [], {}, None
        self.incorrect, self.create, self.ignore = incorrect, create, ignore

    def checkpoint(self, *, expected_selection=None):
        if self.incorrect or self.fields.get(self.point) != expected_selection:
            raise DesktopInputUnavailable('field-changed')
        return {'input_count': len(self.requests)}

    def dispatch(self, request):
        self.requests.append(request.copy())
        if request['action'] == 'click':
            self.point = request['y']
            if self.point == 780:
                password, confirm = next((p, c) for p, c in ((578, 636), (468, 526), (412, 470)) if p in self.fields)
                if self.fields.get(confirm) == self.fields[password]:
                    raise AssertionError('Create cannot be clicked with equal confirmation')
                if self.create:
                    self.create()
        if request['action'] == 'text' and self.point != self.ignore:
            self.fields[self.point] = request['text']


class LinuxCreateMismatchScriptTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / 'empty-target'

    def test_fields_are_read_back_and_click_only_follows_restored_mismatch(self):
        owner = InputControl()
        facts = linux_create_mismatch(owner, self.target)
        self.assertEqual([value['phase'] for value in facts['phases']],
                         ['password', 'unequal-confirmation', 'destination', 'size', 'equal-confirmation-control',
                          'unequal-restored', 'password-retained', 'unequal-after-click', 'password-after-click'])
        self.assertTrue(facts['target_directory_unchanged'])
        self.assertEqual(facts['helper_action_absence'], 'unverified')
        self.assertEqual(facts['cancellation'], 'normal-window-close-required')
        self.assertEqual(len([value for value in owner.requests if value['action'] == 'click'
                             and (value['x'], value['y']) == (1004, 780)]), 1)
        published = json.dumps(facts).encode()
        texts = [value['text'] for value in owner.requests if value['action'] == 'text']
        self.assertFalse(any(value in published or value.hex().encode() in published for value in texts))
        self.assertEqual(list(self.target.iterdir()), [])

    def test_mode_panel_shifts_only_native_luks_defaults(self):
        for system, expected in (('Linux', [463, 521, 578, 636]), ('DragonFly', [463, 521, 578, 636]),
                                 ('FreeBSD', [353, 411, 468, 526]), ('OpenBSD', [297, 355, 412, 470])):
            with self.subTest(system=system):
                owner = InputControl()
                linux_create_mismatch(owner, self.root / system, system=system)
                self.assertEqual([item['y'] for item in owner.requests if item['action'] == 'click'][:4], expected)

    def test_netbsd_cgd_form_uses_its_native_fields_without_scrolling(self):
        owner = InputControl()
        result = linux_create_mismatch(owner, self.target, system='NetBSD')
        self.assertTrue(result['target_directory_unchanged'])
        actions = [value['action'] for value in owner.requests]
        self.assertEqual(len(actions), 45)
        self.assertNotIn('scroll', actions)
        self.assertEqual([value['y'] for value in owner.requests if value['action'] == 'click'],
                         [297, 355, 412, 470, 412, 470, 297, 355, 470, 470, 412, 780, 470, 412])
        self.assertIn(str(self.target / 'refused.cgd').encode(), [value['text'] for value in owner.requests if value['action'] == 'text'])

    def test_incorrect_initial_controls_prevent_any_typed_input_or_button_click(self):
        owner = InputControl(incorrect=True)
        with self.assertRaisesRegex(DesktopInputUnavailable, 'field-changed'):
            linux_create_mismatch(owner, self.target)
        self.assertEqual(owner.requests, [])

    def test_existing_target_content_is_refused_before_any_input(self):
        self.target.mkdir(mode=0o700)
        (self.target / 'original').write_bytes(b'preserve original')
        owner = InputControl()
        with self.assertRaisesRegex(DesktopInputUnavailable, 'private-target-unavailable'):
            linux_create_mismatch(owner, self.target)
        self.assertEqual(owner.requests, [])
        self.assertEqual((self.target / 'original').read_bytes(), b'preserve original')

    def test_ignored_confirmation_prevents_click(self):
        owner = InputControl(ignore=636)
        with self.assertRaisesRegex(DesktopInputUnavailable, 'field-changed'):
            linux_create_mismatch(owner, self.target)
        self.assertFalse(any(request.get('y') == 780 for request in owner.requests))

    def test_create_then_unlink_cannot_pass(self):
        def temporary_entry():
            time.sleep(0.02)
            path = self.target / 'unexpected'
            path.touch()
            path.unlink()
        with self.assertRaisesRegex(DesktopInputUnavailable, 'target-directory-changed'):
            linux_create_mismatch(InputControl(create=temporary_entry), self.target)

    def test_new_target_content_after_click_cannot_pass(self):
        owner = InputControl(create=lambda: (self.target / 'unexpected').touch())
        with self.assertRaisesRegex(DesktopInputUnavailable, 'target-directory-changed'):
            linux_create_mismatch(owner, self.target)
