import json
import runpy
import sys
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.planning.capacity import GIB, case_capacity
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.linux.linux_cross_mode import cross_mode_recipe, cross_mode_recipes
from lurker_lab.suites.linux.linux_cross_mode_lifecycle import (
    PRIVILEGED, USER, USER_LUKS_HOSTS, Interchange, command, lifecycle_recipe, login_workers, mode_pairs,
)
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.linux.linux_cross_mode_control import CrossMode, prove_kernel_backing
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.worker import required_capabilities


class CrossModeTests(unittest.TestCase):
    def test_capacity_reserves_fixture_space_on_the_assigned_work_filesystem(self):
        with patch("lurker_lab.suites.planning.capacity.allocation_capacity", return_value={"ready": False}) as measure:
            record = case_capacity({"result_root": "/reports"}, "/assigned/work",
                                   {"HOME": "/qa", "TMPDIR": "/tmp"}, "archlinux", cross_mode_recipe("archlinux"))
        self.assertEqual(measure.call_args.args[0]["work"], ("/assigned/work", GIB))
        self.assertTrue(record["admission_enforced"])
        self.assertFalse(record["ready"])

    def test_login_mode_binds_a_nested_native_raw_mount_inside_its_session(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "runtime"
            case = CrossMode("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup", root, runtime)
            case.source.touch()
            source = case.source.stat()
            case.claim = (source.st_dev, source.st_ino)
            session = runtime / ("lurker-userspace-" + str(os.getuid())) / "volume-control"
            session.mkdir(parents=True)
            mount = case.mounts["unprivileged"]
            (session / "session.json").write_text(json.dumps({
                "source": str(case.source), "source_device": source.st_dev, "source_inode": source.st_ino,
                "mountpoint": str(mount), "filesystem_mount_id": 287, "raw_mount_id": 245,
            }))
            mounted = (287, "0:74", "fuse.lurker-fs", "lurker-fs", ["rw"])
            raw = (245, "0:64", "fuse.veracrypt", "veracrypt", ["rw"])
            with patch.object(case, "loop_records", return_value=[]), \
                 patch("lurker_lab.suites.linux.linux_cross_mode_control.mount_at", return_value=mounted), \
                 patch("lurker_lab.suites.linux.linux_cross_mode_control.mounts") as mounts:
                mounts.return_value = [(session / "raw" / ".veracrypt_aux_mnt1", raw)]
                self.assertEqual(case.identify("unprivileged"), (287, 245, *case.claim))
                mounts.return_value = [(session / "raw-foreign" / ".veracrypt_aux_mnt1", raw)]
                with self.assertRaisesRegex(ValueError, "do not identify"):
                    case.identify("unprivileged")

    def test_native_mapper_slave_must_back_the_exact_source_device_and_inode(self):
        source = SimpleNamespace(st_dev=os.makedev(8, 1), st_ino=396)
        mount = (9, "253:7", "ext4", "/dev/mapper/lurker-test", ["rw"])
        loop = {"name": "/dev/loop12", "back-ino": 396, "back-maj:min": "8:1", "offset": 0, "ro": False}
        with patch.object(Path, "resolve", return_value=Path("/dev/dm-7")), \
             patch.object(Path, "read_text", return_value="253:7\n"), \
             patch.object(Path, "iterdir", return_value=iter((Path("/sys/class/block/dm-7/slaves/loop12"),))):
            self.assertEqual(prove_kernel_backing(source, mount, [loop]), ("253:7", "/dev/loop12", "8:1", 396))
        for change in ({"back-ino": 397}, {"back-maj:min": "8:2"}, {"name": "/dev/loop11"}):
            with self.subTest(change=change), \
                 patch.object(Path, "resolve", return_value=Path("/dev/dm-7")), \
                 patch.object(Path, "read_text", return_value="253:7\n"), \
                 patch.object(Path, "iterdir", return_value=iter((Path("/sys/class/block/dm-7/slaves/loop12"),))):
                with self.assertRaisesRegex(ValueError, "does not back"):
                    prove_kernel_backing(source, mount, [loop | change])

    def test_new_pilot_uses_the_standard_installed_package_dependency(self):
        registry = supported_operations("archlinux")
        catalog, rows = development_catalog(["archlinux"], "1" * 64, registry, suite="linux-cross-mode")
        self.assertEqual(catalog["kind"], "cross-mode-pilot")
        case, = [row for row in rows if row["key"] == cross_mode_recipe("archlinux")["key"]]
        self.assertEqual(case["requires"][0].split("/")[:2], ["archlinux", "B05"])
        self.assertIn("login-user-reopen-and-read", case["assertions"])
        recipe = catalog["recipes"][case["recipe_sha256"]]
        self.assertEqual(recipe["operation"], "linux-cross-mode")
        self.assertEqual(required_capabilities(recipe),
                         {"host.linux-filesystem", "fuse.device-access", "kernel.module.fuse", "kernel.module.dm_crypt"})
        with self.assertRaisesRegex(ValueError, "linux-cross-mode"):
            development_catalog(["archlinux"], "1" * 64, registry - {"linux-cross-mode"}, suite="linux-cross-mode")

    def test_btrfs_profiles_are_independent_of_product_discovery_and_each_other(self):
        for qualified in ((), ('luks1',), ('luks2',), ('luks1', 'luks2')):
            gates = {method: frozenset(LINUX) if method in qualified else frozenset()
                     for method in ('luks1', 'luks2')}
            with self.subTest(qualified=qualified), patch.dict(USER_LUKS_HOSTS, gates):
                recipes = [recipe for host in LINUX for recipe in cross_mode_recipes(host)]
                self.assertEqual(len(recipes), len({recipe['key'] for recipe in recipes}))
                profiles = [recipe['parameters'] for recipe in recipes if recipe['parameters']['filesystem'] == 'btrfs']
                positive = [row for row in profiles if not row['expected_refusal']]
                self.assertEqual(sum(len(row['modes']) == 1 for row in positive), 144 + 36 * len(qualified))
                self.assertEqual(sum(len(row['modes']) == 2 for row in positive), 72 * (1 + len(qualified)))
                self.assertEqual(sum(row['expected_refusal'] for row in profiles), 6 * (2 - len(qualified)))
                for row in positive:
                    self.assertEqual(set(row['inputs']), {'page.txt', 'bitcoin.pdf', 'ethereum.pdf', 'transformer.pdf'})
                    if USER in row['modes']:
                        self.assertIn(row['backend'], ('veracrypt', *qualified))

    def test_confined_mount_parent_never_moves_ciphertext_or_inherits_session_variables(self):
        from lurker_lab.common.commands import BUILD_ENVIRONMENT
        from lurker_lab.suites.linux.linux_userspace_veracrypt import UserspaceVeraCrypt
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            owner = SimpleNamespace(host_id='ubuntu', uid=os.getuid())
            source = root / 'vault'
            source.write_bytes(b'encrypted')
            item = SimpleNamespace(identity=owner, case=Mock(), source=source, environment={'TMPDIR': str(root)})
            with patch('lurker_lab.suites.linux.linux_userspace_veracrypt.Path', return_value=root):
                parent = root / str(owner.uid)
                parent.mkdir(mode=0o700)
                UserspaceVeraCrypt.reserve_mounts(item)
            self.assertTrue(item.target.is_relative_to(parent))
            self.assertEqual(item.environment, {'TMPDIR': str(item.temporary)})
            self.assertFalse(set(item.environment) - BUILD_ENVIRONMENT)
            item.login_mounts.release(source)
            self.assertFalse(list(parent.iterdir()))
            self.assertEqual(source.read_bytes(), b'encrypted')

    def test_login_runtime_is_private_and_never_recursively_retired(self):
        from lurker_lab.suites.linux.linux_login_mounts import LoginMounts
        with tempfile.TemporaryDirectory() as folder:
            parent = Path(folder).resolve()
            runtime = parent / 'runtime'
            runtime.mkdir(mode=0o700)
            alias = parent / 'link'
            alias.symlink_to(runtime, target_is_directory=True)
            with self.assertRaises((OSError, ValueError)):
                LoginMounts(alias, Mock())
            runtime.chmod(0o755)
            with self.assertRaises(ValueError):
                LoginMounts(runtime, Mock())
            runtime.chmod(0o700)
            claim = LoginMounts(runtime, Mock())
            claim.initialize()
            claim.runtime.mkdir(mode=0o700)
            lock = claim.runtime / 'operation.lock'
            lock.touch(mode=0o600)
            sentinel = claim.target / 'unreleased'
            sentinel.touch()
            with lock.open('rb') as stream:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(ValueError):
                    claim.retire(stream.fileno())
                self.assertTrue(sentinel.exists())
                sentinel.unlink()
                with self.assertRaises(ValueError):
                    claim.retire(None)
                claim.retire(stream.fileno())
            self.assertEqual(list(runtime.iterdir()), [])


    def test_version_gate_is_host_specific_and_cannot_enable_another_version(self):
        with patch.dict(USER_LUKS_HOSTS, {'luks1': frozenset({'opensuse'}), 'luks2': frozenset()}):
            self.assertIn((PRIVILEGED, USER), mode_pairs('opensuse', 'luks1'))
            self.assertEqual(mode_pairs('debian', 'luks1'), [(PRIVILEGED,)])
            self.assertEqual(mode_pairs('opensuse', 'luks2'), [(PRIVILEGED,)])
            with self.assertRaises(ValueError):
                lifecycle_recipe('opensuse', 'luks2', (USER,), 'aes', 'passphrase')
            with self.assertRaises(ValueError):
                lifecycle_recipe('opensuse', 'luks1', (PRIVILEGED,), 'aes', 'keyfile', refusal=True)

    def test_commands_never_wrap_the_product_or_send_a_keyfile_for_close(self):
        for mode in (USER, PRIVILEGED):
            for method in ('veracrypt', 'luks1', 'luks2'):
                for action in ('create', 'mount', 'unmount'):
                    argv = command('/installed', method, mode, action, '/image', '/target', cipher='twofish', key='/key')
                    self.assertEqual(argv[:6], ['/installed', action, '--mode', mode, '--method', method])
                    self.assertEqual('--key-file' in argv, action != 'unmount')
                    self.assertEqual('--cipher' in argv, action == 'create')
                    if action == 'unmount':
                        self.assertEqual(argv[6:], ['/target'])

    def test_interchange_uses_original_mode_after_append_and_stops_before_unverified_close(self):
        for modes in ((PRIVILEGED,), (USER,), (USER, PRIVILEGED), (PRIVILEGED, USER)):
            volume = Mock(spec=Interchange)
            volume.case = Mock(recipe={'parameters': {'expected_refusal': False}})
            volume.modes, volume.key, volume.identity = modes, None, SimpleNamespace(uid=1500)
            volume.environment, volume.inputs, volume.account = {}, Mock(), Mock()
            volume.initial_headers = None
            volume.case.private_operation.return_value = {'status': 'completed', 'exit': 1, 'protocol_valid': True}
            volume.observe_mode.return_value = {'mount': {'root': {}}}
            volume.headers.return_value = None
            with patch('lurker_lab.suites.linux.linux_cross_mode_lifecycle.observe_unrelated_directory_access'), \
                 patch('lurker_lab.suites.linux.linux_cross_mode_lifecycle.unrelated_access_denied', return_value=True):
                Interchange.exercise(volume)
            self.assertEqual([call.args[:2] for call in volume.launch.call_args_list],
                             [('create', modes[0]), ('write', modes[0]), ('append', modes[-1]), ('verify', modes[0])])
            self.assertEqual([call.args[0] for call in volume.workload.call_args_list],
                             ['write', 'namespace', 'append', 'verify'])
            self.assertEqual(volume.case.command.call_count, 3)
        volume.case.retained = []
        volume.active = {'requested_mode': USER}
        with patch('lurker_lab.suites.linux.linux_cross_mode_lifecycle.mount_at', return_value=('changed',)):
            volume.target = Path('/fixture/mount')
            self.assertFalse(Interchange.cleanup(volume)['clean'])
        volume.case.cleanup_operation.assert_not_called()

    def test_verified_pre_payload_failure_retires_the_fixture_only_after_release(self):
        scope = 'lurker_lab.suites.linux.linux_cross_mode_lifecycle.'
        with tempfile.TemporaryDirectory() as directory, patch(scope + 'mount_at', return_value=None), \
             patch(scope + 'cleanup_private_trees', return_value={'clean': True}) as dispose:
            volume = Interchange.__new__(Interchange)
            volume.identity = SimpleNamespace(uid=os.getuid())
            volume.target = Path(directory) / 'mount'
            volume.source = Path(directory) / 'container/image'
            volume.target.mkdir(mode=0o700)
            volume.source.parent.mkdir(mode=0o700)
            volume.runtime = Path(directory) / 'runtime'
            volume.fixture_dirs = volume.source.parent.lstat(), volume.target.lstat()
            volume.released = Mock(return_value=True)
            volume.key = volume.original = None
            failure = {'id': 'create-exit', 'status': 'FAIL', 'observed': 1}
            case = volume.case = SimpleNamespace(status='FAIL', reason='assertion', steps=[failure], retained=[])
            self.assertTrue(volume.cleanup()['clean'])
            self.assertEqual(case.status, 'FAIL')
            volume.released.assert_called_once_with('cleanup-closed', cleanup=True)
            for value in (None, -1, 0, True):
                failure['observed'] = value
                self.assertFalse(volume.cleanup()['clean'])
            failure['observed'] = 1
            volume.released.return_value = False
            self.assertFalse(volume.cleanup()['clean'])
            volume.released.return_value = True
            case.retained = [{'kind': 'process'}]
            self.assertFalse(volume.cleanup()['clean'])
            case.retained = []
            staging = volume.source.parent / '.volume.lurker-tmp'
            staging.mkdir(mode=0o700)
            self.assertFalse(volume.cleanup()['clean'])
            dispose.assert_called_once_with(case)
            staging.rmdir()
            volume.source.touch()
            volume.original = {'inode': volume.source.stat().st_ino}
            failure.update(id='closed-header-profile', observed=False)
            volume.initial_headers = (None, ['fixed'])
            volume.headers = Mock(return_value=volume.initial_headers)
            import fcntl
            with volume.source.open('rb') as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(volume.cleanup()['problem'], 'fixture-locked')
            self.assertTrue(volume.cleanup()['clean'])
            volume.headers.return_value = (None, ['changed'])
            self.assertFalse(volume.cleanup()['clean'])
            volume.headers.return_value = volume.initial_headers
            failure['id'] = 'append-exit'
            self.assertFalse(volume.cleanup()['clean'])
            failure['id'] = 'closed-header-profile'
            volume.target.rename(Path(directory) / 'previous-mount')
            volume.target.mkdir(mode=0o700)
            self.assertFalse(volume.cleanup()['clean'])
            self.assertEqual(dispose.call_count, 2)

    def test_tcrypt_profile_requires_one_private_prompt_and_the_original_keyfile(self):
        from lurker_lab.suites.interfaces.credential_smoke import keyfile_snapshot
        from lurker_lab.suites.interfaces.terminal_credentials import PASSPHRASE_ENTRY
        from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header
        with tempfile.TemporaryDirectory() as directory:
            volume = Interchange.__new__(Interchange)
            volume.case = Mock(work=Path(directory))
            volume.source = volume.case.work / 'image'
            volume.cryptsetup = '/usr/sbin/cryptsetup'
            volume.environment, volume.inputs, volume.original = {}, Mock(), {}
            volume.method, volume.cipher = 'veracrypt', 'serpent'
            volume.headers = Mock(return_value=(None, ['start', 'end']))
            result = {'status': 'completed', 'protocol_valid': True, 'prompts': 1, 'terminal_eof': True,
                      'retained': False, 'exit': 0, 'tcrypt_header': expected_tcrypt_header('serpent')}
            call = volume.case.private_terminal_operation
            for key in (None, volume.case.work / 'binary.key'):
                volume.key = key
                if key is not None:
                    key.touch(mode=0o600)
                    key.write_bytes(bytes(range(32)))
                volume.original_key = None if key is None else keyfile_snapshot(key)
                secret = b'private-control-value' if key is None else None
                call.return_value = result
                self.assertTrue(volume.authenticate_profile(secret))
                args = call.call_args.args
                key_option = [] if key is None else ['--key-file', str(key)]
                self.assertEqual(args[1], [volume.cryptsetup, 'tcryptDump', '--veracrypt', '--batch-mode',
                                           *key_option, str(volume.source)])
                self.assertEqual(args[5:], (['Enter passphrase for ' + str(volume.source) + ': '], [secret or b'']))
                self.assertEqual(call.call_args.kwargs['credential_mode'], PASSPHRASE_ENTRY)
                self.assertEqual(call.call_args.kwargs['output_profile'], 'tcrypt-header')
                for change in ({'status': 'timeout'}, {'exit': 1}, {'protocol_valid': False}, {'retained': True},
                               {'prompts': 0}, {'prompts': 2}, {'terminal_eof': False},
                               {'tcrypt_header': expected_tcrypt_header('aes')}):
                    call.return_value = result | change
                    self.assertFalse(volume.authenticate_profile(secret))
            call.reset_mock()
            key.write_bytes(bytes(reversed(range(32))))
            self.assertFalse(volume.authenticate_profile(None))
            call.assert_not_called()
            self.assertNotIn('private-control-value', str(volume.case.add_evidence.call_args_list))

    def test_create_failure_diagnostics_match_only_bounded_public_literals(self):
        from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics
        from lurker_lab.suites.interfaces.terminal_worker import output_options
        parameters = lifecycle_recipe('opensuse', 'veracrypt', (USER,), 'serpent', 'keyfile')['parameters']
        for operation, diagnostics in parameters['private_diagnostics'].items():
            output_options(True, diagnostics)
            if operation == 'create':
                facts = terminal_diagnostics(b'lurker: New container is still in use.\r\n', diagnostics)
                self.assertEqual([key for key, value in facts.items() if value], ['publication-busy'])
                self.assertFalse(terminal_diagnostics(b'prefix lurker: New container is still in use.', diagnostics)
                                 ['publication-busy'])

    def test_login_luks_failure_flags_require_exact_public_lines_on_the_selected_route(self):
        from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics
        from lurker_lab.suites.interfaces.terminal_worker import output_options
        message = b'lurker: LUKS worker failed to bind its private mount.'
        for method in ('luks1', 'luks2'):
            with patch.dict(USER_LUKS_HOSTS, {method: frozenset({'ubuntu'})}):
                for modes, phases in [((USER,), {'create', 'write', 'append', 'verify'}),
                                      ((PRIVILEGED, USER), {'append'}), ((USER, PRIVILEGED), {'create', 'write', 'verify'}),
                                      ((PRIVILEGED,), set())]:
                    params = lifecycle_recipe('ubuntu', method, modes, 'aes', 'keyfile')['parameters']
                    flags = params.get('private_diagnostics', {})
                    self.assertEqual(set(flags), phases)
                    for phase, diagnostics in flags.items():
                        output_options(True, diagnostics)
                        facts = terminal_diagnostics(b'private\n' + message + b'\r\n', diagnostics)
                        self.assertEqual([name for name, value in facts.items() if value], ['mount-bind'])
                        self.assertEqual('format-failed' in facts, phase == 'create')
                        self.assertFalse(any(terminal_diagnostics(b'prefix ' + message, diagnostics).values()))
                        self.assertTrue(all(type(fact) is bool for fact in facts.values()))

    def test_new_user_mount_rejects_provider_substitution_elevated_workers_and_pid_reuse(self):
        owner = {'version': 2, 'provider': 'luks1_v1', 'owner_uid': 1200, 'filesystem_mount_id': 5,
                 'raw_mount_id': 4, 'process': {'pid': 50, 'start_time': 789},
                 'crypto_process': {'pid': 51, 'start_time': 789}}
        scope = 'lurker_lab.suites.linux.linux_cross_mode_lifecycle.'
        process = {'state': 'S', 'start_ticks': 789}
        def status(pid, name):
            return (f'Pid: {pid}\nTgid: {pid}\nUid: 1200 1200 1200 1200\nGid: 100 100 100 100\n'
                    'CapEff: 0\nCapPrm: 0\nCapAmb: 0\n').encode()
        with patch(scope + 'linux_process_stat', return_value=process), patch(scope + 'linux_proc_bytes', side_effect=status):
            self.assertEqual(login_workers(owner, 'luks1', 1200, 100, 5, 4)['crypto']['pid'], 51)
            for change in ({'provider': 'luks2_v1'}, {'owner_uid': 0}, {'version': 1}, {'raw_mount_id': 6},
                           {'crypto_process': owner['process']}, {'process': {'pid': 50, 'start_time': 790}}):
                with self.assertRaises(ValueError):
                    login_workers(owner | change, 'luks1', 1200, 100, 5, 4)
            for raw in (status(50, 'status').replace(b'CapEff: 0', b'CapEff: 1'),
                        status(50, 'status').replace(b'1200 1200', b'1200 0')):
                with patch(scope + 'linux_proc_bytes', return_value=raw), self.assertRaises(ValueError):
                    login_workers(owner, 'luks1', 1200, 100, 5, 4)

    def test_race_requires_one_matching_live_mount_and_no_signal_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = CrossMode("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup", root, root / "runtime")
            for losing_status, expected in ((1, "privileged"), (-9, None), (0, None)):
                with self.subTest(losing_status=losing_status):
                    first = Mock(**{"poll.return_value": None, "wait.return_value": 0})
                    second = Mock(**{"poll.return_value": None, "wait.return_value": losing_status})
                    with patch("lurker_lab.suites.linux.linux_cross_mode_control.subprocess.Popen", side_effect=[first, second]) as start, \
                         patch("lurker_lab.suites.linux.linux_cross_mode_control.mount_at",
                               side_effect=lambda path: (9, "253:1", "ext4", "/dev/mapper/lurker-test", ["rw"])
                               if path == case.mounts["privileged"] else None):
                        self.assertEqual(case.race(), expected)
                        self.assertEqual(case.race_outcome["exits"], {"privileged": 0, "unprivileged": losing_status})
                    privileged, login = [call.args[0] for call in start.call_args_list]
                    expected = [case.binary, "mount", "--method", "veracrypt", "--mode"]
                    self.assertEqual(privileged[:6], [*expected, "privileged"])
                    self.assertEqual(login[:6], [*expected, "unprivileged"])

    def test_standalone_login_interchanges_use_the_four_pinned_inputs_and_verify_five_digests(self):
        script = Path(__file__).resolve().parents[2] / 'cases/test-linux-cross-mode.py'
        login = runpy.run_path(str(script))['login_matrix']
        from lurker_lab.suites.storage.payload_spec import payload_expectations
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tools = 'lurker_lab.suites.'
            real_mkdtemp = tempfile.mkdtemp
            launches = []

            def launch(argv, **options):
                launches.append(argv)
                if argv[1] == 'create':
                    descriptor = os.open(argv[-2], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    os.ftruncate(descriptor, 512 * 1024**2)
                    os.close(descriptor)
                return Mock(**{'wait.return_value': 0})

            def phase(guard, inputs, name, journal):
                self.assertEqual(set(inputs), set(payload_expectations('write')))
                return {'files': payload_expectations(name)}

            mount = {'mount_id': '15', 'readonly': False, 'root': {'uid': os.getuid(), 'mode': 0o40700},
                     'namespace': 'test', 'filesystem': 'btrfs'}
            row = (15, '0:42', 'btrfs', '/fixture', ['rw', 'nosuid', 'nodev'])
            with (patch.object(sys, 'path', list(sys.path)), patch('platform.freedesktop_os_release', return_value={'ID': 'opensuse-leap'}),
                  patch('tempfile.mkdtemp', side_effect=lambda **kw: real_mkdtemp(dir=root)),
                  patch('subprocess.Popen', side_effect=launch),
                  patch(tools + 'linux.linux_state.storage_state', return_value={'devices': [], 'mount_namespace': 'test'}),
                  patch(tools + 'linux.linux_cross_mode_control.mount_at', return_value=row),
                  patch(tools + 'linux.linux_cross_mode_control.prove_login_backing'),
                  patch(tools + 'storage.mounted_identity.linux_mount_identity', return_value=mount),
                  patch(tools + 'storage.mounted_identity.MountGuard'),
                  patch(tools + 'storage.mounted_payload.run_payload_phase', side_effect=phase),
                  patch(tools + 'storage.mounted_namespace.run_namespace_phase') as namespace,
                  patch.dict(USER_LUKS_HOSTS, {'luks1': frozenset(), 'luks2': frozenset()})):
                self.assertEqual(login('/fixture-cli', root / 'result'), 0)
            result = json.loads((root / 'result').read_text())
            self.assertEqual(namespace.call_count, 6)
            self.assertEqual(len(launches), 6 * 7)
            self.assertEqual([entry['method'] for entry in result['cases']], ['luks1', 'luks2', *['veracrypt'] * 4])
            for entry in result['cases']:
                self.assertEqual([len(phase['payload_sha256']) for phase in entry['phases']], [4, 5, 5])
                self.assertEqual([phase['mode'] for phase in entry['phases']],
                                 [entry['modes'][0], entry['modes'][-1], entry['modes'][0]])

    def test_race_views_use_the_runtime_and_preserve_replaced_mountpoints(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            case = CrossMode("/cli", "/sudo", "/losetup", root, runtime)
            self.assertEqual(case.source.parent, root)
            self.assertEqual(case.key.parent, root)
            for path in case.mounts.values():
                self.assertEqual(path.parent, runtime)
                path.mkdir(mode=0o700)
                case.allocated[path] = path.lstat()
            path = case.mounts["unprivileged"]
            original = runtime / "original"
            path.rename(original)
            path.mkdir(mode=0o700)
            self.assertFalse(case.safe_fixture_cleanup())
            self.assertTrue(path.is_dir())
            path.rmdir()
            original.rename(path)
            self.assertTrue(case.safe_fixture_cleanup())
            self.assertFalse(list(runtime.iterdir()))

    def test_native_command_timeout_retains_the_fixture(self):
        case = CrossMode("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup",
                         Path("/private-test"), Path("/private-test/runtime"))
        with patch("lurker_lab.suites.linux.linux_cross_mode_control.subprocess.run",
                   side_effect=subprocess.TimeoutExpired(["operation"], 120)):
            with self.assertRaises(subprocess.TimeoutExpired):
                case.run(["operation"])
        self.assertFalse(case.safe_fixture_cleanup())


if __name__ == "__main__":
    unittest.main()
