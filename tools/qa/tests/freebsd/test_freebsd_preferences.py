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
    def test_unmounted_managed_startup_requires_the_original_directories_and_session(self):
        from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences
        from lurker_lab.suites.storage.storage_inventory import ADAPTERS

        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        fixture = FreeBSDPreferences.__new__(FreeBSDPreferences)
        fixture.vault, fixture.point = root / 'vault', root / 'point'
        fixture.vault.mkdir()
        fixture.point.mkdir()
        fixture.cipher = mount_root_metadata(fixture.vault.stat())
        fixture.underlay = mount_root_metadata(fixture.point.stat())
        fixture.cli, fixture.backend = '/usr/local/bin/lurker', 'cryptomator'
        fixture.case, fixture.environment = Mock(work=root, retained=[]), {}
        fixture.adapter = ADAPTERS['FreeBSD']
        fixture.probe = Mock()
        fixture.probe.process.return_value = {'pid': 21}
        fixture.mounted = Mock(return_value=False)
        fixture.backing = {'transaction': 'original'}
        fixture.backing_action = Mock(return_value=fixture.backing)
        session = dict(schema=2, managed={'protocol': 1}, readonly=False, mounted_directory=None,
                       backend=fixture.backend, mount_identity=None, source=str(fixture.vault),
                       mountpoint=str(fixture.point), process={'pid': 21}, supervisor={'pid': 22},
                       source_identity={k: fixture.cipher[k] for k in ('device', 'inode')},
                       managed_underlay={k: fixture.underlay[k] for k in ('device', 'inode')})
        lookup = self.enterContext(patch('lurker_lab.suites.storage.storage_inventory.case_sessions'))
        fixture.session_remains = Mock(return_value=True)
        for change in (dict(mount_identity='other'), dict(managed_underlay={}), dict(readonly=True),
                       dict(managed={'protocol': 2}), dict(source_identity={}), dict(mountpoint='/elsewhere')):
            lookup.return_value = [session | change]
            with self.subTest(change=change):
                self.assertEqual(fixture.cleanup({}), (False, False))
        lookup.return_value = [session]
        fixture.mounted.return_value = True
        self.assertFalse(fixture.close_pending_session())
        fixture.mounted.return_value = False
        fixture.original_mount = {'mount_id': 'other'}
        self.assertFalse(fixture.close_pending_session())
        fixture.original_mount = None
        fixture.case.cleanup_operation.assert_not_called()
        fixture.case.cleanup_operation.return_value = {'status': 'completed', 'exit': 0}
        fixture.session_remains.side_effect = [True, False]
        fixture.backing_action.side_effect = [fixture.backing, {'status': 'retired'}]
        fixture.inventory = Mock(return_value={'valid': True})
        self.assertEqual(fixture.cleanup({'valid': True}), (True, True))
        fixture.case.cleanup_operation.assert_called_once_with(
            'preferences-close-owned', [fixture.cli, 'unmount', '--method', 'cryptomator', str(fixture.vault)],
            root, {}, timeout_seconds=120)

    def test_stopped_session_requires_a_failed_command_dead_socket_and_absent_processes(self):
        import os
        import socket
        from lurker_lab.common.records import atomic_json
        from lurker_lab.suites.freebsd.freebsd_folder_close import retire_stopped_session

        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch('lurker_lab.suites.storage.storage_inventory.directory_runtime', return_value=root))
        folder = root / 'session-72-1234'
        folder.mkdir(mode=0o700)
        vault, point = root / 'vault', root / 'point'
        cipher = dict(device=10, inode=50)
        session = dict(backend='cryptomator', source=str(vault), mountpoint=str(point), readonly=False,
                       process={'pid': 31}, supervisor={'pid': 32}, source_identity=cipher)
        atomic_json(folder / 'session.json', session)
        atomic_json(folder / 'backend-process.json', session['process'])
        atomic_json(folder / 'backend-result.json', dict(code=1, signal=None, closed_ack=False))
        fixture = Mock(vault=vault, point=point, backend='cryptomator', cipher=cipher)
        fixture.mounted.return_value = False
        terminal = dict(argv=fixture.cli_argv(), status='completed', exit=1, retained=False, protocol_valid=True,
                        terminal_eof=True, process={'pid': 72})
        intent = root / 'release-storage'
        intent.mkdir(mode=0o700)
        fixture.adapter.process.return_value = {'absent': True}
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(folder / 'control.sock'))
            os.chmod(folder / 'control.sock', 0o600)
            listener.listen()
            self.assertFalse(retire_stopped_session(fixture, session, terminal, intent))
        for changed in (dict(exit=0), dict(process={'pid': 7}), dict(retained=True)):
            self.assertFalse(retire_stopped_session(fixture, session, terminal | changed, intent))
        fixture.adapter.process.return_value = {'pid': 31}
        self.assertFalse(retire_stopped_session(fixture, session, terminal, intent))
        fixture.adapter.process.return_value = {'absent': True}
        (folder / 'unexpected').touch()
        self.assertFalse(retire_stopped_session(fixture, session, terminal, intent))
        (folder / 'unexpected').unlink()
        self.assertEqual(len(list(folder.iterdir())), 4)
        self.assertTrue(retire_stopped_session(fixture, session, terminal, intent))
        self.assertFalse(folder.exists())
        self.assertTrue((intent / 'retire-session').is_dir())
        fixture.case.cleanup_operation.assert_not_called()

    def test_unreadable_unbound_mount_requires_cryfs_and_no_retained_command(self):
        import errno
        from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences

        life = FreeBSDPreferences.__new__(FreeBSDPreferences)
        life.backend = "cryfs"
        life.case = Mock(retained=[], evidence=[])
        life.point, life.probe = Path("/mnt/test"), Mock()
        life.probe.read_mount.side_effect = OSError(errno.ENXIO, "unreadable")
        life.close_failed_mount = Mock(return_value=False)
        self.assertFalse(life.close_owned_mount())
        life.close_failed_mount.return_value = True
        self.assertTrue(life.close_owned_mount())
        life.case.retained = ["terminal"]
        self.assertEqual(life.cleanup({}), (False, False))
        with patch.object(DirectoryPreferences, "close_owned_mount", return_value=False) as normal:
            life.backend = "gocryptfs"
            self.assertFalse(life.close_owned_mount())
            normal.assert_called_once()
        life.backend = "cryfs"
        life.original_mount = {"mount_id": "bound"}
        with self.assertRaises(OSError):
            life.close_owned_mount()
        life.original_mount = None
        life.probe.read_mount.side_effect = OSError(errno.EPERM, "denied")
        with self.assertRaises(PermissionError):
            life.close_owned_mount()
        self.assertEqual(life.close_failed_mount.call_count, 2)

    def test_managed_startup_close_requires_one_unbound_session_in_any_phase(self):
        from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences

        life = FreeBSDPreferences.__new__(FreeBSDPreferences)
        life.backend, life.vault, life.point = "cryptomator", Path("vault"), Path("point")
        life.case = Mock(retained=[], steps=[{"id": "reopen-exit"}])
        life.close_failed_mount = Mock(return_value=False)
        with patch.object(DirectoryPreferences, "close_owned_mount", return_value=False) as normal, \
                patch("lurker_lab.suites.freebsd.freebsd_preferences.case_sessions") as sessions:
            unbound = {"mount_identity": None}
            sessions.return_value = [unbound]
            self.assertFalse(life.close_owned_mount())
            normal.assert_not_called()
            life.close_failed_mount.return_value = True
            self.assertTrue(life.close_owned_mount())
            for records in ([], [{"mount_identity": "bound"}], [unbound, unbound]):
                sessions.return_value = records
                self.assertFalse(life.close_owned_mount())
            sessions.return_value = [unbound]
            life.original_mount = {"mount_id": "bound"}
            self.assertFalse(life.close_owned_mount())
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

    def test_live_foreground_cryfs_prevents_release_after_the_wrapper_exits(self):
        import os
        import pwd
        from lurker_lab.suites.freebsd import freebsd_folder_close as close

        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        source, point = root / "vault", root / "payload/mount"
        source.mkdir(mode=0o700)
        point.mkdir(mode=0o700, parents=True)
        uid = os.getuid()
        request = dict(uid=uid, source=str(source), point=str(point), device=source.stat().st_dev,
                       backend="cryfs", sha256="a" * 64, profile=[21, 22])
        row = f"cryfs@{source} on {point} (fusefs.cryfs, nosuid, read-only, mounted by {pwd.getpwuid(uid).pw_name})"
        original = Path.stat

        def stat(path, *args, **kwargs):
            if str(path) == "/usr/local/bin/lurker":
                return SimpleNamespace(st_uid=0, st_mode=0o100755)
            return original(path, *args, **kwargs)

        with (patch.object(Path, "stat", stat), patch.object(Path, "resolve", lambda p, **k: p),
              patch.object(close, "sha256_file", return_value=request["sha256"]),
              patch.object(close, "case_sessions", return_value=[]),
              patch.object(close.subprocess, "check_output", return_value=row),
              patch.object(close.subprocess, "run") as run,
              patch("os.kill", side_effect=ProcessLookupError()), patch("os.killpg") as group):
            with self.assertRaisesRegex(ValueError, "group is still active"):
                close.close_failed_mount(request)
            group.assert_called_once_with(22, 0)
            run.assert_not_called()
        compile(close.close_program(), "<close>", "exec")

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
        result = dict(status="completed", exit=1, retained=False, terminal_eof=True, protocol_valid=True, prompts=1,
                      argv=["-o", "ro", str(life.vault), str(life.point)], guardian={"pid": 2}, process={"pid": 3})
        log = work / "log"
        log.write_text(json.dumps(dict(closed=True, source=str(life.vault))))
        life.case.cleanup_operation.return_value = dict(status="completed", exit=0, log=str(log))
        with patch.object(DirectoryPreferences, "close_owned_mount") as cleanup:
            for change in (dict(argv=["other"]), dict(retained=True), dict(exit=0)):
                (work / name).write_text(json.dumps(result | change))
                self.assertFalse(life.close_owned_mount())
            cleanup.assert_not_called()
            life.case.cleanup_operation.assert_not_called()
            (work / name).write_text(json.dumps(result))
            self.assertTrue(life.close_owned_mount())
            self.assertEqual(json.loads(life.case.cleanup_operation.call_args.kwargs["control_input"])["profile"], [2, 3])
            timeout = result | dict(status="timeout", exit=-15, protocol_error="deadline", protocol_valid=False)
            for change in (dict(exit=None), dict(retained=True), dict(terminal_eof=False), dict(prompts=0),
                           dict(protocol_valid=True), dict(protocol_error="changed")):
                (work / name).write_text(json.dumps(timeout | change))
                self.assertFalse(life.close_owned_mount())
            life.case.cleanup_operation.assert_called_once()
            (work / name).write_text(json.dumps(timeout))
            self.assertTrue(life.close_owned_mount())
            self.assertEqual(life.case.cleanup_operation.call_count, 2)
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
        from lurker_lab.suites.resources import CaseResources

        case = Mock(work=work, retained=[], recipe={'id': 'R02'}, started='start', resuming=False,
                    plan=dict(round='control', deadline='2099-01-01T00:00:00Z'),
                    planned=dict(host='freebsd', key='R02', recipe_sha256='a' * 64), plan_sha256='1' * 64)
        case.resources = CaseResources(case, None)
        case.resources.run_actions = lambda actions: actions(case)
        case.request.side_effect = lambda request: case.resources.directory_source()

        def check(identifier, observed):
            if identifier == 'first-mount-identified' and observed is False:
                raise CaseFailed(identifier)

        case.check.side_effect = check
        lifecycle = DirectoryPreferences.__new__(DirectoryPreferences)
        lifecycle.case = case
        lifecycle.inputs = Mock()
        lifecycle.environment = {}
        lifecycle.backend = 'cryfs'
        lifecycle.cipher = None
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

    def test_cryfs_normal_reopen_cannot_mask_a_missing_directory_after_worker_loss(self):
        import errno
        import os
        from lurker_lab.suites.cases import Case
        from lurker_lab.suites.directories.directory_payload_case import execute_directory_payload

        catalog, rows = development_catalog(['freebsd'], '1' * 64, supported_operations('freebsd'), suite='regression')
        cases = {row['id']: row for row in rows if '/cryfs/ufs2/' in row['key']}
        normal = cases['R02']['assertions']
        self.assertLess(normal.index('first-close-exit'), normal.index('second-preferences-match'))
        self.assertNotIn('fault-target-exited', normal)

        row = cases['R03']
        sequence = ['write-payload-sync-payload-directory', 'write-payload-sync-mount-root',
                    'write-payload-phase-complete', 'fault-target-exited', 'fault-close-reported',
                    'fault-session-removed', 'append-mount-identified', 'append-payload-open-directory',
                    'append-payload-append-page-txt']
        self.assertEqual([name for name in row['assertions'] if name in sequence], sequence)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        recipe = catalog['recipes'][row['recipe_sha256']]
        case = Case({'schema': 3, 'round': 'control'}, row, recipe, '1' * 64, root / 'facts', root / 'work', '2' * 64)
        for check in recipe['assertions']:
            if check['id'] == 'append-payload-pinned-inputs':
                break
            case.check(check['id'], check['expected'])

        mount = {'mount_id': 'reopened'}
        actions = [dict(id='pinned-inputs', status='PASS', mount_before=mount, mount_after=mount),
                   dict(id='open-directory', status='FAIL', mount_before=mount, errno=errno.ENOENT)]
        owner = dict(uid=os.getuid(), gid=os.getgid())
        receipt = dict(**owner, phase='append', mount=mount, actions=actions, status='FAIL', first_failure='open-directory')
        log = case.work / 'payload-result'
        log.write_text(json.dumps(dict(**owner, schema=1, pid=34, receipt=receipt)))
        case.operation = Mock(return_value=dict(status='completed', exit=1, process={'pid': 34}, log=log))
        life = Mock(case=case, identity=SimpleNamespace(**owner))
        life.inputs.tools = {'python': 'python'}
        life.payload_request.return_value = {}
        with self.assertRaises(CaseFailed):
            execute_directory_payload(life, 'append', mount)
        case.cleanup = 'clean'
        result = case.finish()
        self.assertEqual((result['status'], result['reason']), ('FAIL', 'assertion'))
        self.assertEqual(result['steps'][-1]['id'], 'append-payload-open-directory')
        evidence = json.loads((case.result_root / result['evidence'][-1]).read_text())
        self.assertEqual(evidence['receipt']['actions'][-1]['errno'], errno.ENOENT)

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
