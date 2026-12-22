import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.directories.directory_preferences import DirectoryPreferences, writable_freebsd_preferences_mount
from lurker_lab.suites.freebsd.freebsd_preferences import BACKENDS, OPERATION, registered_mount_matches
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.qualification_scope import preferences_scope_keys
from lurker_lab.suites.worker import required_capabilities, required_tools


class FreeBSDPreferencesTests(unittest.TestCase):
    def test_unreadable_first_mount_requires_cryfs_and_no_retained_command(self):
        import errno
        from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences

        life = FreeBSDPreferences.__new__(FreeBSDPreferences)
        life.backend = "cryfs"
        life.case = Mock(status="FAIL", retained=[], recipe={"id": "V02"}, steps=[{"id": "write-mount-identified"}])
        life.point, life.probe = Path("/mnt/test"), Mock()
        life.probe.read_mount.side_effect = OSError(errno.ENXIO, "unreadable")
        life.close_failed_mount = Mock(return_value=False)
        with patch.object(DirectoryPreferences, "cleanup", return_value=(True, True)) as cleanup:
            self.assertEqual(life.cleanup({}), (False, False))
            cleanup.assert_not_called()
            life.close_failed_mount.return_value = True
            self.assertEqual(life.cleanup({}), (True, True))
            cleanup.assert_called_once()
            for change in (dict(retained=["terminal"]), dict(status="PASS"), dict(steps=[{"id": "other"}])):
                with patch.multiple(life.case, **change):
                    life.cleanup({})
            life.backend = "gocryptfs"
            life.cleanup({})
            life.backend = "cryfs"
            life.probe.read_mount.side_effect = OSError(errno.EPERM, "denied")
            life.cleanup({})
            self.assertEqual(life.close_failed_mount.call_count, 2)

    def test_only_a_failed_first_mount_can_request_a_managed_close(self):
        from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences

        life = FreeBSDPreferences.__new__(FreeBSDPreferences)
        life.backend, life.vault, life.point = "cryptomator", Path("vault"), Path("point")
        step = {"id": "write-exit", "observed": 1}
        life.case = Mock(status="FAIL", retained=[], recipe={"id": "V02"}, steps=[step])
        life.close_failed_mount = Mock(return_value=False)
        with patch.object(DirectoryPreferences, "cleanup", return_value=(True, True)) as cleanup, \
                patch("lurker_lab.suites.freebsd.freebsd_preferences.case_sessions") as sessions:
            sessions.return_value = [{"mount_identity": None}]
            self.assertEqual(life.cleanup({}), (False, False))
            cleanup.assert_not_called()
            life.close_failed_mount.return_value = True
            self.assertEqual(life.cleanup({}), (True, True))
            for change in (dict(retained=["terminal"]), dict(status="PASS"),
                           dict(steps=[step | {"observed": 0}]), dict(steps=[step | {"id": "wrong-exit"}])):
                with patch.multiple(life.case, **change):
                    life.cleanup({})
            for records in ([], [{"mount_identity": "bound"}]):
                sessions.return_value = records
                life.cleanup({})
            self.assertEqual(life.close_failed_mount.call_count, 2)

    def test_unreadable_close_requires_the_same_backing_and_session(self):
        from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences

        life = FreeBSDPreferences.__new__(FreeBSDPreferences)
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        life.backend = "cryfs"
        life.vault, life.point = root / "vault", root / "point"
        life.vault.mkdir()
        life.cipher = mount_root_metadata(life.vault.stat())
        life.case = Mock(work=root, retained=[])
        life.admin, life.identity, life.environment = "/bin/python", SimpleNamespace(uid=23), {}
        life.installed = {"files": {"usr/local/bin/lurker": {"sha256": "original"}}}
        life.backing = {"directory": {"device": life.cipher["device"]}}
        life.backing_action = Mock(return_value={})
        life.session_remains = Mock(return_value=False)
        self.assertFalse(life.close_failed_mount())
        life.backing_action.return_value = life.backing
        self.assertFalse(life.close_failed_mount())
        life.case.cleanup_operation.assert_not_called()
        life.session_remains.return_value = True
        log = root / "log"
        log.write_text(json.dumps(dict(closed=True, source=str(life.vault))))
        life.case.cleanup_operation.return_value = dict(status="completed", exit=0, log=str(log))
        self.assertTrue(life.close_failed_mount())
        request = json.loads(life.case.cleanup_operation.call_args.kwargs["control_input"])
        self.assertEqual(request["source"], str(life.vault))
        self.assertEqual(request["point"], str(life.point))
        self.assertEqual(request["sha256"], "original")
        life.case.cleanup_operation.return_value["exit"] = 1
        self.assertFalse(life.close_failed_mount())

    def test_failed_profile_uses_the_recorded_read_only_command_without_opening_the_mount(self):
        from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences

        life = FreeBSDPreferences.__new__(FreeBSDPreferences)
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        life.vault, life.point, life.backend = work / "vault", work / "mount", "cryfs"
        life.vault.mkdir()
        life.cipher = mount_root_metadata(life.vault.stat())
        life.backing = {"directory": {"device": life.cipher["device"]}}
        life.backing_action = Mock(return_value=life.backing)
        life.admin, life.identity, life.environment = "/bin/python", SimpleNamespace(uid=23), {}
        life.installed = {"files": {"usr/local/bin/lurker": {"sha256": "original"}}}
        life.session_remains = Mock(return_value=False)
        life.probe = Mock()
        life.probe.mount_present.return_value = True
        name = "evidence/case-cryfs-profile-terminal.json"
        life.case = Mock(work=work, retained=[], status="FAIL", result_root=work, evidence=[name], prefix="case",
                         recipe={"id": "V09"}, steps=[{"id": "cryfs-profile-exit"}])
        (work / "evidence").mkdir()
        result = dict(status="completed", exit=1, retained=False, terminal_eof=True,
                      argv=["-o", "ro", str(life.vault), str(life.point)], guardian={"pid": 2}, process={"pid": 3})
        log = work / "log"
        log.write_text(json.dumps(dict(closed=True, source=str(life.vault))))
        life.case.cleanup_operation.return_value = dict(status="completed", exit=0, log=str(log))
        with patch.object(DirectoryPreferences, "cleanup", return_value=(True, True)) as cleanup:
            for change in (dict(argv=["other"]), dict(retained=True), dict(exit=0)):
                (work / name).write_text(json.dumps(result | change))
                self.assertEqual(life.cleanup({}), (False, False))
            cleanup.assert_not_called()
            life.case.cleanup_operation.assert_not_called()
            (work / name).write_text(json.dumps(result))
            self.assertEqual(life.cleanup({}), (True, True))
            self.assertEqual(json.loads(life.case.cleanup_operation.call_args.kwargs["control_input"])["profile"], [2, 3])
            life.probe.read_mount.assert_not_called()

    def test_cryfs_create_allows_for_the_temporary_mount_and_close(self):
        lifecycle = DirectoryPreferences.__new__(DirectoryPreferences)
        lifecycle.identity = SimpleNamespace(system="FreeBSD")
        lifecycle.cli, lifecycle.environment, lifecycle.inputs = "lurker", {}, Mock()
        lifecycle.case = Mock(recipe={"parameters": {}})
        lifecycle.case.private_terminal_operation.return_value = dict(protocol_valid=True, status="completed",
            argv=[], exit=0, duration_ms=192000, published_log=None)
        for method, action, limit in (("cryfs", "create", 420), ("cryfs", "mount", 150), ("pefs", "create", 150)):
            lifecycle.backend = method
            lifecycle.terminal(action, action, ["vault"], b"test")
            self.assertEqual(lifecycle.case.private_terminal_operation.call_args.kwargs["timeout_seconds"], limit)

    def test_credential_refusals_use_one_private_prompt_and_leave_the_original_paths(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        vault, point = work / 'vault', work / 'mount'
        vault.mkdir()
        point.mkdir()
        secret = '  Example credential 密碼  '.encode()
        recipe = {'id': 'R07', 'parameters': {'terminal_input': 'passphrase-entry'}}
        case = Mock(work=work, recipe=recipe)
        case.private_terminal_operation.return_value = {
            'protocol_valid': True, 'status': 'completed', 'argv': [], 'exit': 1, 'duration_ms': 0, 'published_log': None,
        }
        lifecycle = DirectoryPreferences.__new__(DirectoryPreferences)
        lifecycle.case, lifecycle.inputs, lifecycle.environment = case, Mock(), {}
        lifecycle.vault, lifecycle.point = vault, point
        lifecycle.backing = {'status': 'ready'}
        lifecycle.backing_action = Mock(return_value=lifecycle.backing)
        lifecycle.create_vault, lifecycle.terminal = Mock(), Mock()
        lifecycle.observe_mount = Mock(return_value={'mountpoint': str(point)})
        lifecycle.cli_argv = Mock(side_effect=lambda action, operands: [action, *operands])
        lifecycle.session_remains = Mock(return_value=False)
        lifecycle.mounted = Mock(return_value=False)
        lifecycle.cipher = mount_root_metadata(vault.lstat())
        with patch('lurker_lab.suites.directories.directory_preferences.credential_entry_secret', return_value=secret):
            lifecycle.exercise_credentials()
        lifecycle.create_vault.assert_called_once_with(secret)
        lifecycle.terminal.assert_called_once_with('credential-open', 'mount', [vault, point], secret)
        observed = [(call.args[0], call.args[-2:], call.kwargs['credential_mode'])
                    for call in case.private_terminal_operation.call_args_list]
        self.assertEqual(observed, [
            ('trimmed-password', (['Passphrase: '], [secret.strip()]), 'passphrase-entry'),
            ('empty-password', (['Passphrase: '], [b'']), 'passphrase-entry'),
            ('cancelled-create', (['Passphrase: '], [None]), 'passphrase-entry'),
        ])
        self.assertEqual([call.args for call in case.check.call_args_list if call.args[0].endswith('publication-absent')],
                         [('trimmed-password-publication-absent', True), ('empty-password-publication-absent', True),
                          ('cancelled-create-publication-absent', True)])

    def test_native_mount_refusal_records_the_first_assertion_and_retains_unverified_storage(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (work / 'vault').mkdir()
        case = Mock(work=work, retained=[], recipe={'id': 'R02'})

        def check(identifier, observed):
            if identifier == 'first-mount-identified' and observed is False:
                raise CaseFailed(identifier)

        case.check.side_effect = check
        lifecycle = DirectoryPreferences.__new__(DirectoryPreferences)
        lifecycle.case = case
        lifecycle.inputs = Mock()
        lifecycle.environment = {}
        lifecycle.filesystem = 'ufs2'
        lifecycle.identity = SimpleNamespace(host_id='freebsd', uid=work.stat().st_uid)
        lifecycle.point = work / 'payload/mount'
        lifecycle.transaction = 'original-transaction'
        lifecycle.backing_action = Mock(return_value={'status': 'ready', 'directory': {
            'path': str(work), 'device': work.stat().st_dev}})
        lifecycle.terminal = Mock()
        lifecycle.observe_mount = Mock(side_effect=ValueError('unverified native mount'))
        lifecycle.payload = Mock()
        with (patch('lurker_lab.suites.directories.directory_preferences.capture_storage', return_value=(None, {'valid': True})),
              patch.object(lifecycle, 'mounted', return_value=True),
              self.assertRaisesRegex(CaseFailed, 'first-mount-identified')):
            lifecycle.run()
        case.add_evidence.assert_any_call('first-mount-error', {'problem': 'unverified native mount'})
        self.assertEqual(case.check.call_args.args, ('first-mount-identified', False))
        self.assertEqual(case.cleanup, 'retained')
        self.assertEqual(case.retained, [{'kind': 'freebsd-preferences-backing', 'transaction': lifecycle.transaction,
                                         'reason': 'protocol'}])
        lifecycle.payload.assert_not_called()
        case.cleanup_operation.assert_not_called()

    def test_only_writable_filesystems_for_the_assigned_engine_are_accepted(self):
        for backend, accepted in (('cryfs', {'fusefs', 'fusefs.cryfs'}), ('pefs', {'pefs'}), ('other', set()),
                                  ('gocryptfs', {'fusefs', 'fusefs.gocryptfs', 'fusefs.gocryptf'})):
            for filesystem in {'fusefs', 'fusefs.cryfs', 'fusefs.other', 'pefs', 'ufs', 'fusefs.gocryptfs', 'fusefs.gocryptf'}:
                with self.subTest(backend=backend, filesystem=filesystem):
                    mount = {'filesystem': filesystem, 'readonly': False}
                    self.assertEqual(writable_freebsd_preferences_mount(mount, backend), filesystem in accepted)
                    self.assertFalse(writable_freebsd_preferences_mount(mount | {'readonly': True}, backend))

    def test_profile_and_regression_select_identical_installed_r02_recipes(self):
        selections = []
        for suite in ('regression', 'freebsd-profile'):
            catalog, rows = development_catalog(['freebsd'], '1' * 64, supported_operations('freebsd'), suite=suite)
            selected = {row['key']: catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'R02'}
            self.assertEqual(set(selected), set(preferences_scope_keys('freebsd')))
            self.assertEqual({recipe['parameters']['backend'] for recipe in selected.values()}, set(BACKENDS))
            for recipe in selected.values():
                self.assertEqual(recipe['operation'], OPERATION)
                self.assertEqual(required_tools(recipe), {'python', 'cc'})
                fuse = set() if recipe['parameters']['backend'] == 'pefs' else {'fuse.device-access'}
                self.assertEqual(required_capabilities(recipe), fuse)
                self.assertEqual(recipe['requires'][0].split('/')[:2], ['freebsd', 'B05'])
            selections.append(selected)
        self.assertEqual(*selections)

    def test_supported_session_record_forms_bind_the_original_native_mount(self):
        expected = {'source': 'lurker-directory-engine', 'mountpoint': '/owned/case/payload/mount',
                    'mount_id': 'fsid:0102030405060708', 'filesystem': 'fusefs'}
        native = {'source': expected['source'], 'target': expected['mountpoint'], 'filesystem': 'fusefs', 'fsid': list(range(1, 9))}
        text = f"{native['source']} on {native['target']} (fusefs, local)"
        self.assertTrue(registered_mount_matches(text, expected))
        self.assertTrue(registered_mount_matches('freebsd-fsid:' + json.dumps(native), expected))
        self.assertFalse(registered_mount_matches(text.replace('/mount', '/mount-alias'), expected))
        for change in ({'fsid': [0] * 8}, {'target': '/elsewhere'}, {'source': 'other-engine'}, {'filesystem': 'ufs'}):
            self.assertFalse(registered_mount_matches('freebsd-fsid:' + json.dumps(native | change), expected))
