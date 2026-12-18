"""Script checks; actual desktop acceptance requires installed Lurker."""

from datetime import timedelta
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.desktop.desktop_mismatch_driver import private_home_state, run_mismatch


class PrivateHomeControls(unittest.TestCase):
    def test_empty_directory_file_and_file_change_are_distinct(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            empty = private_home_state(root)
            (root / 'session').mkdir(mode=0o700)
            directories = private_home_state(root)
            self.assertNotEqual(empty, directories)
            (root / 'session/state').write_bytes(b'initial')
            files = private_home_state(root)
            self.assertNotEqual(directories, files)
            self.assertEqual(files, private_home_state(root))
            (root / 'session/state').write_bytes(b'changed')
            self.assertNotEqual(files, private_home_state(root))

    def test_links_and_multiple_file_links_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'file').write_bytes(b'private')
            (root / 'link').symlink_to(root / 'file')
            with self.assertRaises(ValueError):
                private_home_state(root)
            (root / 'link').unlink()
            os.link(root / 'file', root / 'second')
            with self.assertRaises(ValueError):
                private_home_state(root)


class MismatchDriverControls(unittest.TestCase):
    def run_flow(self, *, refuse=False, home_change=False, refuse_start=False, change_target=False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        request = {'schema': 1, 'root': str(root), 'desktop': {'root': str(root / 'display')},
                   'lock': {'uid': os.getuid()}, 'helper_sha256': '1' * 64,
                   'deadline': utc_text(utc_now() + timedelta(minutes=2))}
        app = SimpleNamespace(poll=lambda: None)
        calls = []
        class Client:
            process = None
            completed = None
            def __init__(self, *args):
                pass
            def start(self):
                calls.append('watch')
                if refuse_start:
                    raise ValueError('watch unavailable')
            def control(self, role):
                calls.append(role)
            def begin(self):
                calls.append('begin')
            def finish(self):
                calls.append('finish')
                if refuse:
                    raise ValueError('fixed injected refusal')
                return {'unexpected_executions': 0}
            def wait(self):
                calls.append('wait')
        def desktop(packet, *, workflow):
            home = root / 'display/home'
            home.mkdir(parents=True, mode=0o700)
            try:
                workflow(SimpleNamespace(application=app))
            except ValueError:
                if not refuse_start:
                    raise
            if change_target:
                (root / 'negative-target/unexpected').touch()
            calls.append('close')
            if home_change:
                (home / 'new-session').mkdir()
            return {'status': 'failed' if refuse_start else 'passed', 'cleanup': 'clean', 'retained': [],
                    'observations': {'normal_close_sent': True, 'desktop_exit': 0}}
        def mismatch(owner, target):
            calls.append('input')
            self.assertEqual(list(target.iterdir()), [])
            return {'target_directory_unchanged': True}
        with patch('lurker_lab.suites.desktop.desktop_mismatch_driver.platform.system', return_value='Linux'), \
             patch('lurker_lab.suites.desktop.desktop_mismatch_driver.HelperExecClient', Client), \
             patch('lurker_lab.suites.desktop.desktop_mismatch_driver.run_desktop', side_effect=desktop), \
             patch('lurker_lab.suites.desktop.desktop_mismatch_driver.linux_create_mismatch', side_effect=mismatch):
            result = run_mismatch(request)
        self.assertEqual(read_json(root / 'result.json'), result)
        return result, calls, read_json(root / 'eventual.json')

    def test_observation_spans_input_and_normal_close_before_retirement(self):
        result, calls, eventual = self.run_flow()
        self.assertEqual(calls, ['watch', 'before', 'begin', 'input', 'close', 'after', 'finish', 'wait'])
        self.assertEqual((result['status'], result['cleanup'], eventual['cleanup']), ('passed', 'clean', 'clean'))

    def test_refused_start_preserves_both_baselines_and_never_passes(self):
        for changed in (True, False):
            result, calls, eventual = self.run_flow(refuse_start=True, change_target=changed)
            self.assertEqual(calls, ['watch', 'close', 'wait'])
            self.assertEqual(result['status'], 'failed')
            self.assertTrue(result['private_home_unchanged'])
            self.assertEqual(result['target_directory_unchanged'], not changed)
            self.assertEqual(eventual['cleanup'], 'clean')

    def test_observer_refusal_is_still_failure_after_clean_retirement(self):
        result, calls, eventual = self.run_flow(refuse=True)
        self.assertEqual((result['status'], result['cleanup'], eventual['cleanup']), ('failed', 'clean', 'clean'))
        self.assertIsNone(result['helper_execution'])
        self.assertEqual(calls[-1], 'wait')

    def test_new_empty_session_directory_fails_even_without_a_new_file(self):
        result, _, eventual = self.run_flow(home_change=True)
        self.assertEqual(result['status'], 'failed')
        self.assertFalse(result['private_home_unchanged'])
        self.assertEqual(eventual['cleanup'], 'clean')
