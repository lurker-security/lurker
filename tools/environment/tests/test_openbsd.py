import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.openbsd import configure_memory, prepare


class OpenbsdSetupControls(unittest.TestCase):
    def test_xvfb_observation_and_unmatched_releases_never_install(self):
        from lurker_lab.environment import openbsd
        compile(openbsd.INSTALL_XVFB, 'install-xvfb', 'exec')
        guest = SimpleNamespace(system="OpenBSD", release="8.0", arch="amd64")
        with tempfile.TemporaryDirectory() as root, patch.object(openbsd, 'XVFB', Path(root) / 'Xvfb'), \
                patch.object(openbsd, 'fetch_pinned') as fetch:
            self.assertEqual(openbsd.prepare_xvfb(guest, root, apply=False, owner={}), ([], False))
            guest.release = "8.1"
            self.assertEqual(openbsd.prepare_xvfb(guest, root, apply=True, owner={}), ([], False))
            guest.release = "8.0"
            openbsd.XVFB.touch(mode=0o755)
            self.assertEqual(openbsd.prepare_xvfb(guest, root, apply=True, owner={}), ([], True))
            fetch.assert_not_called()

    def test_refuses_non_native_or_unprivileged_calls_before_accessing_settings(self):
        for system, uid in (('Linux', 0), ('OpenBSD', 1300)):
            with self.subTest(system=system, uid=uid), patch('platform.system', return_value=system), \
                    patch('os.geteuid', return_value=uid), self.assertRaises(ValueError):
                configure_memory('apply', 1300, {})

    def test_reports_boot_configuration_separately_from_live_readiness(self):
        before = {'at_boot': None, 'allowkmem': '0', 'reboot_required': True}
        after = dict(before, at_boot='1', changed=True)
        with tempfile.TemporaryDirectory() as directory, \
                patch('lurker_lab.environment.openbsd.snapshot', side_effect=[before, after]) as snapshot:
            changes, observed = prepare(SimpleNamespace(), directory, apply=True, owner={'token': 'control'})
            self.assertEqual(observed, after)
            self.assertEqual(changes[0]['status'], 'reboot-required')
            self.assertEqual(json.loads((Path(directory)/'openbsd-memory-maps.json').read_text()), changes[0])
            self.assertEqual(snapshot.call_count, 2)

    def test_inspection_and_repeat_do_not_change_configured_settings(self):
        for apply, before in ((False, {'at_boot': None}), (True, {'at_boot': '1', 'reboot_required': True})):
            with self.subTest(apply=apply), tempfile.TemporaryDirectory() as directory, \
                    patch('lurker_lab.environment.openbsd.snapshot', return_value=before) as snapshot:
                self.assertEqual(prepare(SimpleNamespace(), directory, apply=apply, owner={}), ([], before))
                self.assertEqual(list(Path(directory).iterdir()), [])
                snapshot.assert_called_once()

    def test_unsuccessful_publication_preserves_the_started_change(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch('lurker_lab.environment.openbsd.snapshot', side_effect=[{'at_boot': None}, {'at_boot': '0'}]):
            with self.assertRaises(RuntimeError):
                prepare(SimpleNamespace(), directory, apply=True, owner={})
            record = json.loads((Path(directory)/'openbsd-memory-maps.json').read_text())
            self.assertEqual(record['status'], 'started')
