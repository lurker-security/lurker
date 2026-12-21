from contextlib import nullcontext
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.cases import Case
from lurker_lab.suites.macos import macos_desktop_controls as mac
from lurker_lab.suites.schema import plan_row
from test_schema import plan


class MacDesktopControlsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        archive = self.root / 'tools.zip'
        archive.write_bytes(b'inert worker')
        self.inputs = SimpleNamespace(environment={'PATH': '/usr/bin', 'UNSAFE': 'discard'},
                                      tools_archive=archive, tools_sha256=sha256_file(archive))
        self.identity = SimpleNamespace(host_id='macos', system='Darwin', uid=501)
        recipe = mac.macos_controls_recipe('macos')
        row = {name: recipe[name] for name in ('host', 'key', 'id', 'suite', 'requires')}
        row.update(recipe_sha256=sha256(json_bytes(recipe)).hexdigest(),
                   assertions=[item['id'] for item in recipe['assertions']])
        self.case = Case(plan(), plan_row(row), recipe, 'a' * 64, self.root / 'results', self.root / 'work')
        self.shots = self.enterContext(patch.object(self.case, 'add_screenshot', create=True))
        self.enterContext(patch.object(mac, 'os', SimpleNamespace(getuid=lambda: 501, geteuid=lambda: 501,
                                                                  X_OK=1, access=lambda path, mode: True)))
        self.enterContext(patch.object(mac.platform, 'system', return_value='Darwin'))

        def installed(case, state):
            case.artifact_sha256 = 'c' * 64
            case.check('installed-artifact-match', True)
            case.check('installed-desktop-admitted', True)
            return {'binary': '/inert/lurker-desktop', 'sha256': 'b' * 64}

        self.install = self.enterContext(patch.object(mac, 'installed_desktop', side_effect=installed))
        self.final = self.enterContext(patch.object(mac, 'installed_package_unchanged',
                                                   return_value={'bytes_match': True, 'admin_owned': True}))
        self.server = self.enterContext(patch.object(mac, 'MacWindowServer')).return_value
        self.server.readiness.return_value = None
        self.capture = self.enterContext(patch.object(mac, 'MacWindowCapture')).return_value
        self.capture.approved.return_value = True
        self.owner = self.enterContext(patch.object(mac, 'MacWindowInput')).return_value
        self.owner.delivery.watch.return_value = nullcontext()
        self.owner.delivery.counts = {'keyboard': 18, 'mouse_down': 74, 'mouse_up': 74}
        self.enterContext(patch.object(mac, 'MacStorageControls'))
        self.forms = self.enterContext(patch.object(mac, 'MacDesktopForms')).return_value
        self.forms.completed = list(mac.STEPS)
        self.forms.images = {name: name.encode() for name in mac.SCREENSHOTS}
        self.closed = True
        self.desktop = self.enterContext(patch.object(mac, 'run_desktop', side_effect=self.launch))

    def launch(self, desktop, root, server, *, workflow, environment):
        self.assertEqual(environment['HOME'], str(self.case.work / 'home'))
        self.assertEqual(environment['TMPDIR'], str(self.case.work / 'tmp'))
        self.assertNotIn('UNSAFE', environment)
        self.assertEqual(desktop['uid'], self.identity.uid)
        process = {'pid': 42, 'signature': 'original', 'signature_tz': 'UTC'}
        window = {'pid': 42, 'window': 321, 'width': 1160, 'height': 848}
        passed = workflow(Mock(pid=42), window)
        return {'status': 'passed' if passed and self.closed else 'failed',
                'cleanup': 'clean' if self.closed else 'retained', 'retained': [] if self.closed else [process],
                'observations': {'process': process, 'window': window, 'focused_window': True,
                                 'software_backend_requested': True, 'normal_close_sent': self.closed,
                                 'desktop_exit': 0 if self.closed else None}}

    def exercise(self):
        return self.case.run(lambda case: mac.macos_controls(case, self.inputs, self.identity, {}))

    def test_approved_sequence_emits_ordered_receipt_and_safe_views(self):
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual([step['id'] for step in result['steps']], self.case.planned['assertions'])
        self.owner.delivery.watch.assert_called_once_with(self.owner)
        self.assertEqual(self.shots.call_args_list, [call(name, name.encode()) for name in mac.SCREENSHOTS])
        self.assertEqual(self.case.recipe['requires'], [mac.key_for('macos', 'B05')])

    def test_file_actions_need_input_approval_and_use_no_capture(self):
        recipe = mac.macos_controls_recipe('macos', workflow='file-round-trip')
        row = {name: recipe[name] for name in ('host', 'key', 'id', 'suite', 'requires')}
        row.update(recipe_sha256=sha256(json_bytes(recipe)).hexdigest(),
                   assertions=[item['id'] for item in recipe['assertions']])
        self.case = Case(plan(), plan_row(row), recipe, 'a' * 64, self.root / 'files', self.root / 'file-work')
        self.capture.approved.return_value = False
        self.owner.delivery.counts = {'keyboard': 24, 'mouse_down': 13, 'mouse_up': 13}
        self.enterContext(patch.object(mac, 'appearance', side_effect=[False, True, False, True]))

        def private_files(ui, name, folder, steps):
            folder.mkdir(mode=0o700)
            (folder / 'private').touch()
            steps.extend(mac.WORKFLOWS[name])

        with patch.object(mac, 'exercise_files', side_effect=private_files):
            result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertFalse((self.case.work / 'payload').exists())
        self.capture.approved.assert_not_called()
        self.forms.run.assert_not_called()

    def test_timeout_preserves_only_delivery_counts_and_error_type(self):
        self.forms.completed = []
        self.forms.run.side_effect = TimeoutError('private value')
        self.owner.delivery.counts = {'keyboard': 0, 'mouse_down': 1, 'mouse_up': 1}
        result = self.exercise()
        self.assertEqual(result['status'], 'FAIL')
        path = self.case.result_root / 'evidence' / (self.case.prefix + '-mac-input-delivery.json')
        self.assertEqual(json.loads(path.read_bytes()), dict(counts=self.owner.delivery.counts, error_type='TimeoutError'))

    def test_no_private_input_after_an_unobserved_click(self):
        ui = Mock()
        confirmed = []
        with patch.object(mac, 'appearance', return_value=False), patch.object(mac.time, 'monotonic', side_effect=[1, 7]):
            with self.assertRaises(TimeoutError):
                mac.confirm_file_input(ui, 'private', confirmed)
        self.assertEqual(confirmed, [])
        ui.click.assert_called_once_with(190, 36)
        ui.field.assert_not_called()

    def test_other_host_or_modified_archive_fails_before_launch(self):
        with self.assertRaises(ValueError):
            mac.macos_controls_recipe('debian')
        self.inputs.tools_archive.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'frozen'):
            self.exercise()
        self.install.assert_not_called()
        self.desktop.assert_not_called()

    def test_no_recording_access_blocks_without_launch_or_prompt(self):
        self.capture.approved.return_value = False
        result = self.exercise()
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'display'))
        self.desktop.assert_not_called()
        self.shots.assert_not_called()

    def test_no_input_approval_blocks_before_capture(self):
        self.server.listen_approved.return_value = False
        self.assertEqual(self.exercise()['status'], 'BLOCKED')
        self.capture.approved.assert_not_called()
        self.desktop.assert_not_called()

    def test_lost_access_requires_clean_close_to_block(self):
        self.forms.run.side_effect = PermissionError('no access')
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('BLOCKED', 'clean'))
        self.shots.assert_not_called()

    def test_unresolved_window_preserves_process_and_failure(self):
        self.closed = False
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(result['steps'][-1]['id'], 'original-desktop-closed')
        self.assertEqual(self.case.retained[0]['pid'], 42)

    def test_wrong_order_stops_at_the_first_missing_state(self):
        self.forms.completed.pop(1)
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(result['steps'][-1]['id'], 'vault-light')
        self.shots.assert_called_once_with('vault-create', b'vault-create')

    def test_missing_or_extra_screenshot_cannot_pass(self):
        self.forms.images.pop('file-encrypt')
        self.forms.images['unauthorized'] = b'private'
        result = self.exercise()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'screenshots-complete')
        self.assertNotIn(call('unauthorized', b'private'), self.shots.call_args_list)

    def test_incomplete_delivery_cannot_pass_with_all_images(self):
        self.owner.delivery.counts['mouse_up'] -= 1
        result = self.exercise()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'native-input-delivered')

    def test_changed_installation_fails_the_final_check(self):
        self.final.return_value['bytes_match'] = False
        result = self.exercise()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'installed-source-unchanged')
