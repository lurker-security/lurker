import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.profiles import load_profile
from lurker_lab.environment.openbsd import configure_memory, openssl_path, prepare


class OpenbsdSetupControls(unittest.TestCase):
    def test_native_openssl_tracks_installed_branches_and_keeps_matching_alias(self):
        with tempfile.TemporaryDirectory() as root:
            alias = Path(root) / 'eopenssl'
            self.assertEqual(openssl_path(str(alias)), str(alias))
            old, current = (Path(root) / name for name in ('eopenssl35', 'eopenssl310'))
            for path, version in ((old, '3.5.1'), (current, '3.10.2'), (Path(root) / 'eopenssl99-old', '9.9.9')):
                path.write_text(f'#!/bin/sh\necho OpenSSL {version}\n')
                path.chmod(0o700)
            alias.symlink_to(old)
            self.assertEqual(openssl_path(str(alias)), str(current))
            current.chmod(0o600)
            self.assertEqual(openssl_path(str(alias)), str(alias))
            alias.unlink()
            self.assertEqual(openssl_path(str(alias)), str(old))

    def test_xvfb_observation_and_unmatched_releases_never_install(self):
        from lurker_lab.environment import openbsd
        compile(openbsd.INSTALL_XVFB, 'install-xvfb', 'exec')
        release, arch, _ = openbsd.XSERV['url'].split('/')[-3:]
        self.assertRegex(release, '^' + load_profile('openbsd')['release_pattern'] + '$')
        guest = SimpleNamespace(system="OpenBSD", release=release, arch=arch)
        with tempfile.TemporaryDirectory() as root, patch.object(openbsd, 'XVFB', Path(root) / 'Xvfb'), \
                patch.object(openbsd, 'fetch_pinned') as fetch:
            self.assertEqual(openbsd.prepare_xvfb(guest, root, apply=False, owner={}), ([], False))
            guest.release = "unmatched"
            self.assertEqual(openbsd.prepare_xvfb(guest, root, apply=True, owner={}), ([], False))
            guest.release = release
            guest.arch = 'unsupported'
            self.assertEqual(openbsd.prepare_xvfb(guest, root, apply=True, owner={}), ([], False))
            guest.arch = arch
            openbsd.XVFB.touch(mode=0o755)
            self.assertEqual(openbsd.prepare_xvfb(guest, root, apply=True, owner={}), ([], True))
            fetch.assert_not_called()
            openbsd.XVFB.unlink()
            fetch.side_effect = RuntimeError('selected set')
            with self.assertRaisesRegex(RuntimeError, 'selected set'):
                openbsd.prepare_xvfb(guest, root, apply=True, owner={})
            self.assertEqual(fetch.call_args.args[0], openbsd.XSERV)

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
            changes, observed = prepare(SimpleNamespace(), directory, apply=True, owner={'token': 'control'},
                                        allow_memory_maps=True)
            self.assertEqual(observed, after)
            self.assertEqual(changes[0]['status'], 'reboot-required')
            self.assertEqual(json.loads((Path(directory)/'openbsd-memory-maps.json').read_text()), changes[0])
            self.assertEqual(snapshot.call_count, 2)

    def test_default_apply_inspection_and_repeat_do_not_change_settings(self):
        for apply, options, before in ((True, {}, {'at_boot': None}), (True, {'allow_memory_maps': 1}, {'at_boot': '0'}),
                                       (False, {'allow_memory_maps': True}, {'at_boot': None}),
                                       (True, {'allow_memory_maps': True}, {'at_boot': '1', 'reboot_required': True})):
            with self.subTest(apply=apply), tempfile.TemporaryDirectory() as directory, \
                    patch('lurker_lab.environment.openbsd.snapshot', return_value=before) as snapshot:
                self.assertEqual(prepare(SimpleNamespace(), directory, apply=apply, owner={}, **options), ([], before))
                self.assertEqual(list(Path(directory).iterdir()), [])
                snapshot.assert_called_once()

    def test_unsuccessful_publication_preserves_the_started_change(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch('lurker_lab.environment.openbsd.snapshot', side_effect=[{'at_boot': None}, {'at_boot': '0'}]):
            with self.assertRaises(RuntimeError):
                prepare(SimpleNamespace(), directory, apply=True, owner={}, allow_memory_maps=True)
            record = json.loads((Path(directory)/'openbsd-memory-maps.json').read_text())
            self.assertEqual(record['status'], 'started')
