"""Exercise the public console collector with eleven deterministic local SSH responses."""

from collections import Counter
from contextlib import ExitStack, contextmanager, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
from io import StringIO
import os
from pathlib import Path
import platform
import shlex
import socket
import subprocess
import sys
from threading import Lock, Thread, local
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from release_fixture import BUILD, release
import historical_tools  # noqa: F401
from lurker_lab.common.inventory import HOST_IDS, load_site
from lurker_lab.common.layout import prepare_layout
from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.ssh import Identity, NATIVE_IDENTITIES, inspect_hosts
from lurker_env.environment.profiles import load_profile
from lurker_env.environment.probes import tool_probe
from lurker_lab.suites import worker
from lurker_lab.suites.bundles import load_json, publish_manifest
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.cli import main
from lurker_lab.common.commands import OPENBSD_COMMAND_START
from lurker_lab.suites.coordinator import PACK_REMOTE
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.evidence_transfer import pack_bundle
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.operations import supported_operations
from lurker_lab.common.checks.physical_mac import PROBE
from archive_plans import execute_archive, prepare_pilot, prepare_qualification
import test_planner as fixtures


class ConsoleCollectionControls(unittest.TestCase):
    @staticmethod
    def reduced_catalog(*args, **kwargs):
        catalog, rows = development_catalog(*args, **kwargs)
        selected = [row for row in rows if row['id'] == 'B01']
        recipes = {row['recipe_sha256']: catalog['recipes'][row['recipe_sha256']] for row in selected}
        return catalog | {'recipes': recipes}, selected

    @contextmanager
    def console_round(self, started, now, withhold, run_host, catalog, *, configure_site=None, drop_launch_reply=None,
                      qualification=False, package=False):
        planner = fixtures.FrozenPilotPlannerTests()
        planner.setUp()
        self.addCleanup(planner.doCleanups)
        site = planner.site if configure_site is None else configure_site(planner.site)
        site.output_root.mkdir(mode=0o700)
        round_id = ('round-' if qualification else 'pilot-') + 'eleven-host-console-control'
        if package:
            round_id = started.strftime("round-%Y%m%dT%H%M%SZ-") + "a" * 32
            release(site.roots["package_root"], HOST_IDS)
        root = site.roots['test_root'] / ('rounds' if qualification else 'pilots') / round_id
        identities = {}
        for host in site.hosts:
            system, arch, distribution = NATIVE_IDENTITIES[host]
            identity = Identity(host, system, arch, 'control', distribution or '', 'control', 1300,
                                str(planner.fixture.root / ('control-' + host)),
                                hashlib.sha256(host.encode()).hexdigest(), 'control-boot-' + host, '/usr/bin/sudo')
            roots = site.hosts[host].resolved_roots(identity.home)
            prepare_layout(roots)
            if package:
                release(Path(roots["package_root"]), [host])
            identities[host] = identity

        launches, downloads, terminal, destinations = Counter(), Counter(), {}, {}
        packed, prepared, lock = {}, {}, Lock()

        # Replay the archived schema using the original test fixture planner.
        def prepare(selected_site, packages, *, staging, **selection):
            self.assertEqual(packages, BUILD)
            options = dict(version=fixtures.tool_identity(), identifier=round_id)
            if qualification:
                self.assertEqual(selection, {"suites": ("all",), "selection": None})
                actual = prepare_qualification(selected_site, planner.source, "HEAD", **options)
            else:
                self.assertEqual(selection, {"pilot": "all", "suites": ["smoke"], "cases": []})
                actual = prepare_pilot(selected_site, planner.source, "HEAD", "all", **options)
            prepared.update(verify_archive(actual))
            return actual

        def job(transport, _python, _tools, _hash, action, job_root, *arguments, timeout=None):
            identity = identities[transport.host.id]
            with lock:
                current = terminal.get(identity.host_id)
            if action == 'launch':
                with lock:
                    self.assertIsNone(current)
                    self.assertEqual(arguments[-1], 'lurker_lab.suites.worker')
                    self.assertEqual(Path(job_root).name, round_id)
                    launches[identity.host_id] += 1
                current = run_host(prepared, transport.host, identity, Path(job_root), arguments[:2])
                with lock:
                    terminal[identity.host_id] = current
                if identity.host_id == drop_launch_reply:
                    if package:
                        from lurker_lab.common.transport.ssh import RemoteError
                        raise RemoteError('controlled SSH interruption after launch acceptance')
                    raise RuntimeError('controlled SSH interruption after launch acceptance')
            if current is None:
                return {'status': 'absent'}
            return {'status': 'running'} if withhold(identity.host_id) else current

        def pack(_python, code, args, *, timeout):
            if code != PACK_REMOTE:
                from lurker_lab.common.retention import remove_tree
                for path in args:
                    self.assertTrue(Path(path).is_relative_to(planner.fixture.root))
                    self.assertEqual(Path(path).name, round_id)
                    remove_tree(path)
                return
            self.assertEqual(code, PACK_REMOTE)
            _tools, _hash, bundle, remote, planned_round, host, plan_sha, manifest_sha = args
            archive = planner.fixture.root / ('transfer-' + host + '.tar.gz')
            with lock:
                if remote not in packed:
                    record = pack_bundle(bundle, archive, planned_round, host, plan_sha, manifest_sha)
                    packed[remote] = archive, record
                return SimpleNamespace(stdout=json_bytes(packed[remote][1]))

        def copy(argv, *, stdin, stdout, stderr, timeout):
            self.assertEqual(stdin, subprocess.DEVNULL)
            command, remote = shlex.split(argv[-1])
            self.assertEqual(command, '/bin/cat')
            self.assertIn(argv[-2], {host.ssh for host in site.hosts.values()})
            with lock:
                archive, record = packed[remote]
                downloads[archive.name] += 1
                destinations[archive.name] = argv[-2]
                self.assertEqual(sha256_file(archive), record['sha256'])
                if package and archive.name == 'transfer-debian.tar.gz' and downloads[archive.name] == 1:
                    stdout.write(archive.read_bytes()[:32])
                    return SimpleNamespace(returncode=255, stderr=b'controlled transfer interruption')
                if package and archive.name == 'transfer-debian.tar.gz' and downloads[archive.name] == 2:
                    partial = Path(stdout.name).parent / 'partial-1.tar.gz'
                    self.assertEqual(partial.read_bytes(), archive.read_bytes()[:32])
                stdout.write(archive.read_bytes())
            return SimpleNamespace(returncode=0, stderr=b'')

        def transfer(_transport, _python, path, target):
            self.assertEqual(Path(target).name, round_id)
            self.assertIn(path.name, {"tools.zip", "inputs.tar.gz", "request.json"})
            remote = private_directory(target) / (sha256_file(path) + Path(path).suffix)
            atomic_bytes(remote, Path(path).read_bytes())
            return str(remote)

        def clock(argv, *, timeout=None):
            if argv == ['/bin/sh', '-c', PROBE]:
                mac = identities['macos']
                facts = dict(model='Mac14,2', hypervisor=0, system=mac.system, arch=mac.arch,
                             release=mac.release, uid=mac.uid, home=mac.home, machine='macos',
                             boot=mac.boot, sudo=mac.sudo, sudo_uid=0, VERSION_ID=mac.distribution_release)
                return SimpleNamespace(stdout=''.join(f'{k}\t{v}\n' for k, v in facts.items()).encode())
            self.assertEqual(argv, ['/bin/date', '+%s'])
            self.assertEqual(timeout, 15)
            return SimpleNamespace(stdout=f'{int(now().timestamp())}\n'.encode())

        with ExitStack() as context:
            patchers = {
                'lurker_lab.suites.cli.load_site': lambda _path, **kwargs: site,
                'lurker_lab.suites.worker.LocalTransport': lambda: SimpleNamespace(run=clock),
                'archive_plans.utc_now': lambda: started,
                'lurker_lab.suites.coordinator.inspect_hosts': lambda _hosts: (identities, {}),
                'lurker_lab.suites.coordinator.SSH': lambda host: SimpleNamespace(host=host, python=pack, run=clock),
                'lurker_lab.suites.coordinator.HostLock': lambda *_args: SimpleNamespace(acquire=lambda: None),
                'lurker_lab.suites.coordinator.resolve': lambda _transport: {'python': sys.executable},
                'lurker_lab.suites.coordinator.transfer_file': transfer,
                'lurker_lab.suites.coordinator.remote_job': job,
                'lurker_lab.suites.coordinator.utc_now': now,
                'lurker_lab.suites.coordinator.subprocess': SimpleNamespace(
                    run=copy, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL,
                    SubprocessError=subprocess.SubprocessError, TimeoutExpired=subprocess.TimeoutExpired),
            }
            if package:
                clock_state = local()

                def monotonic():
                    return getattr(clock_state, 'seconds', 0)

                def advance(delay):
                    clock_state.seconds = monotonic() + delay

                patchers.update({
                    'lurker_lab.suites.qa_planner.tools_identity': fixtures.tool_identity,
                    'lurker_lab.suites.qa_planner.utc_now': lambda: started,
                    'lurker_lab.suites.qa_planner.secrets': SimpleNamespace(token_hex=lambda _: 'a' * 32),
                    'lurker_lab.suites.planning.qa_catalog.qa_catalog': catalog,
                    'lurker_lab.suites.coordinator.contacts': lambda *_: (sorted(identities),
                        lambda name, **kwargs: (identities[name], None)),
                    'lurker_lab.suites.coordinator.time': SimpleNamespace(monotonic=monotonic, sleep=advance),
                })
            elif qualification:
                patchers.update({'archive_plans.qualification_catalog': catalog,
                                 'lurker_lab.suites.coordinator.prepare_qa': prepare})
            else:
                patchers.update({'archive_plans.development_catalog': catalog,
                                 'lurker_lab.suites.coordinator.prepare_qa': prepare})
            for target, value in patchers.items():
                context.enter_context(patch(target, value))
            context.enter_context(patch('lurker_lab.suites.fixtures.bundled_pdf', side_effect=OSError('missing bundled fixture')))
            context.enter_context(redirect_stdout(StringIO()))
            pilot = ['pilot', '--config', 'site.toml', '--build', BUILD, '--host', 'all']
            command = ['all', '--config', 'site.toml', '--build', BUILD] if qualification else pilot
            yield SimpleNamespace(pilot=pilot, command=command, root=root, identities=identities, launches=launches, downloads=downloads,
                                  destinations=destinations, site=site, git=planner.fixture.git)

    def test_deadline_late_receipt_and_duplicate_transfer_keep_snapshot_history(self):
        late_host = 'netbsd'
        started = datetime(2026, 12, 7, tzinfo=timezone.utc)
        cutoff = started + timedelta(days=7)
        late_delivered = False
        with self.console_round(started, lambda: cutoff, lambda host: host == late_host and not late_delivered,
                                self.passing_host_bundle, self.reduced_catalog) as control:
            root, identities = control.root, control.identities
            round_id = root.name
            self.assertEqual(main(control.pilot), 2)
            first = read_json(root / 'reports/1/results.json')
            self.assertEqual(first['counts'], {'PASS': 10, 'MISSING': 1, 'FAIL': 0, 'BLOCKED': 0, 'INVALID': 0, 'planned': 11})
            full = control.site.roots['test_root'] / 'full-report/index.html'
            self.assertEqual(full.read_bytes().count(b'data-outcome="ERROR"'), 1)
            self.assertEqual(first['verdict'], 'INCOMPLETE')
            self.assertEqual({row['host'] for row in first['hosts']}, set(identities))
            self.assertTrue(all((root / 'reports/1/hosts' / host / 'index.html').is_file() for host in identities))
            original = {path: path.read_bytes() for path in (root / 'reports/1').rglob('*') if path.is_file()}
            late_delivered = True
            cutoff += timedelta(seconds=1)
            collect = ['collect', '--config', 'site.toml', '--round', round_id, '--no-wait']
            self.assertEqual(main(collect), 0)
            self.assertEqual(main(collect), 0)
            second = read_json(root / 'reports/2/results.json')
            self.assertEqual(second['counts'], first['counts'] | {'PASS': 11, 'MISSING': 0})
            refreshed = full.read_bytes()
            self.assertEqual(refreshed.count(b'data-outcome="PASS"'), 11)
            self.assertNotIn(b'data-outcome="MISSING"', refreshed)
            self.assertNotIn(b'data-outcome="ERROR"', refreshed)
            self.assertIn(b'data-outcome="NOT RUN"', refreshed)
            with patch.object(subprocess, 'Popen', side_effect=AssertionError('offline report launched a process')):
                self.assertEqual(main(['full-report', '--output-root', str(control.site.roots['test_root'])]), 0)
            self.assertEqual(full.read_bytes(), refreshed)
            self.assertEqual(second['verdict'], 'PASS')
            self.assertEqual({path: path.read_bytes() for path in original}, original)
            self.assertEqual(control.launches, Counter({host: 1 for host in identities}))
            self.assertEqual(control.downloads['transfer-' + late_host + '.tar.gz'], 2)
            self.assertEqual(len(list((root / 'hosts' / late_host).iterdir())), 1)
            self.assertEqual(main(['report', '--round', round_id, '--output-root', str(root.parent), '--revision', '1']), 2)
            self.assertEqual(main(['report', '--round', round_id, '--output-root', str(root.parent)]), 0)

    def test_conflicting_host_identities_leave_the_other_hosts_eligible(self):
        started = datetime(2026, 12, 7, tzinfo=timezone.utc)
        refused = {'debian', 'ubuntu', 'fedora'}
        errors = {}

        with self.console_round(started, lambda: started + timedelta(days=7), lambda _host: False,
                                self.passing_host_bundle, self.reduced_catalog) as control:
            def transport(host):
                assigned = control.identities[host.id]
                facts = {'system': assigned.system, 'arch': assigned.arch, 'release': assigned.release,
                         'ID': 'debian' if host.id == 'fedora' else assigned.distribution,
                         'VERSION_ID': assigned.distribution_release, 'uid': assigned.uid, 'home': assigned.home,
                         'machine': 'debian' if host.id == 'ubuntu' else host.id,
                         'boot': assigned.boot, 'sudo': assigned.sudo, 'sudo_uid': 0}
                output = ''.join(f'{name}\t{value}\n' for name, value in facts.items()).encode()
                return SimpleNamespace(shell=lambda _script: SimpleNamespace(stdout=output))

            def inspect(hosts):
                identities, rejected = inspect_hosts(hosts, transport)
                errors.update(rejected)
                return identities, rejected

            with patch('lurker_lab.suites.coordinator.inspect_hosts', inspect):
                self.assertEqual(main(control.pilot), 2)
            self.assertEqual(set(errors), refused)
            for host in ('debian', 'ubuntu'):
                self.assertIn('duplicate native machine identity: debian, ubuntu', errors[host])
            self.assertIn('unexpected native OS, distribution, or architecture', errors['fedora'])
            self.assertEqual(control.launches, Counter({host: 1 for host in control.identities.keys() - refused}))
            for host in refused:
                self.assertFalse((control.root / 'launch' / host).exists())
            results = read_json(control.root / 'reports/1/results.json')
            self.assertEqual(results['counts'], {'PASS': 8, 'MISSING': 3, 'FAIL': 0, 'BLOCKED': 0, 'INVALID': 0, 'planned': 11})

    def test_alternate_aliases_and_mac_tools_keep_the_same_case_keys(self):
        started = datetime(2026, 12, 7, tzinfo=timezone.utc)
        arguments = (started, lambda: started + timedelta(days=7), lambda _host: False,
                     self.passing_host_bundle, self.reduced_catalog)

        def configure(site):
            file = site.output_root.parent / 'alternate.toml'
            example = Path(__file__).resolve().parents[1] / 'tests/fixtures/local-site.toml'
            text = example.read_text().replace('qa-', 'alternate-').split('[hosts.macos.tools]')[0]
            bin_dir = file.parent / 'custom-tools'
            bin_dir.mkdir(mode=0o700)
            tools = {}
            for name in ('uv', 'cargo', 'rustc', 'go'):
                path = bin_dir / name
                path.write_text(f'#!/bin/sh\nprintf "%s\\n" "custom {name} $*"\n')
                path.chmod(0o700)
                tools[name] = str(path)
            file.write_text(text + '[hosts.macos.tools]\n' + ''.join(f'{key} = "{path}"\n' for key, path in tools.items()))
            return replace(load_site(file), output_root=site.output_root, fixture_cache=site.fixture_cache)

        with self.console_round(*arguments) as original:
            self.assertEqual(main(original.pilot), 0)
            keys = [row['key'] for row in verify_archive(original.root)['plan']['plan']]
            aliases = {host.id: host.ssh for host in original.site.selected()}
        with self.console_round(*arguments, configure_site=configure) as alternate:
            self.assertEqual(main(alternate.pilot), 0)
            self.assertEqual([row['key'] for row in verify_archive(alternate.root)['plan']['plan']], keys)
            expected = {f'transfer-{host}.tar.gz': alias.replace('qa-', 'alternate-') for host, alias in aliases.items()}
            self.assertEqual(alternate.destinations, expected)
            mac = alternate.site.hosts['macos']
            frozen = read_json(alternate.root / 'inventory.json')['hosts']['macos']
            self.assertEqual(frozen['tools'], mac.tools)
            for name, path in mac.tools.items():
                with self.subTest(tool=name):
                    argument = 'version' if name == 'go' else '--version'
                    record = tool_probe(name, mac, {'PATH': '/usr/bin:/bin'}, [argument])
                    self.assertEqual(record['status'], 'ready')
                    self.assertEqual(record['observed'], {'exit': 0, 'path': path, 'version': f'custom {name} {argument}'})

    def test_eleven_workers_run_the_fixed_fixture_and_replay_offline(self):
        program = [sys.executable, '-I', '-S', '-B', '-c', 'print("fixture ready")']
        identifier = 'fixture-output'
        expected = {'exit': 0, 'output': 'fixture ready\n'}
        started = datetime.now(timezone.utc)
        trace, released = Counter(), Counter()
        guard = Lock()
        popen = subprocess.Popen

        def catalog(lockfile_sha256):
            registered = {host: supported_operations(host) for host in HOST_IDS}
            base, rows = self.reduced_catalog(HOST_IDS, lockfile_sha256, registered)
            recipes, selected = {}, []
            for row in rows:
                recipe = base['recipes'][row['recipe_sha256']] | {
                    'assertions': [{'id': identifier, 'comparison': 'exact', 'expected': expected}]}
                digest = hashlib.sha256(json_bytes(recipe)).hexdigest()
                recipes[digest] = recipe
                selected.append(row | {'recipe_sha256': digest, 'assertions': [identifier]})
            return base | {'kind': 'qualification', 'recipes': recipes}, selected

        def run_host(_frozen, _host, _identity, job, request):
            path, digest = request
            self.assertEqual(sha256_file(path), digest)
            result = execute_archive(read_json(path), private_directory(job))
            self.assertFalse(result['lock_retained'])
            return {'status': 'terminal', 'result': result}

        def run_case(case, context):
            inputs = context['inputs']
            case.command(identifier, program, inputs.source, inputs.environment,
                         observe=lambda result: {'exit': result['exit'], 'output': Path(result['log']).read_text()})

        with self.console_round(started, lambda: started + timedelta(days=7), lambda _host: False,
                                run_host, catalog, drop_launch_reply='debian', qualification=True) as control, ExitStack() as context:
            def observe(_host, _profile, identity, _roots, *_args):
                tools = {'git': control.git, 'python': sys.executable}
                return {'ready': True, 'issues': [], 'capabilities': [], 'tools': [], 'selected': tools,
                        'environment': {'HOME': identity.home, 'PATH': '/usr/bin:/bin'},
                        'tool_ready': dict.fromkeys((*tools, 'cargo', 'rustc'), True)}

            def release(host):
                with guard:
                    released[host] += 1

            def host_lock(_transport, identity, token, _round):
                return SimpleNamespace(acquire=lambda: {'token': token}, release=lambda: release(identity.host_id))

            command = program if platform.system() != 'OpenBSD' else [*program[:5], OPENBSD_COMMAND_START, *program]
            home_to_host = {identity.home: host for host, identity in control.identities.items()}

            def local_process(argv, *args, **kwargs):
                if argv == command:
                    env = kwargs['env']
                    host = home_to_host[env['HOME']]
                    self.assertEqual(set(env), {'HOME', 'PATH', 'CARGO_TARGET_DIR', 'TMPDIR', 'LC_ALL', 'LANG', 'TZ', 'TERM'})
                    self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
                    with guard:
                        trace[(host, tuple(argv))] += 1
                else:
                    self.assertIn(argv[0], {'git', control.git, '/bin/ps'}, argv)
                return popen(argv, *args, **kwargs)

            context.enter_context(patch.dict(os.environ, {'PATH': '/usr/bin:/bin', 'HOME': str(control.root.parents[2]),
                                                          'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                                                          'GIT_ALLOW_PROTOCOL': 'file'}, clear=True))
            network = [context.enter_context(patch.object(socket.socket, name, side_effect=AssertionError('unexpected network call')))
                       for name in ('connect', 'connect_ex', 'sendto')]
            native = {'native_identity': lambda host: control.identities[host.id], 'HostLock': host_lock,
                      'tools_identity': fixtures.tool_identity, 'qualification_catalog': catalog, 'observe_inputs': observe,
                      'checkout_capacity': lambda *_args: {'ready': True}, 'execute_case': run_case,
                      'case_capacity': lambda *_args: {'ready': True, 'admission_enforced': True}}
            for name, value in native.items():
                context.enter_context(patch.object(worker, name, value))
            context.enter_context(patch.object(subprocess, 'Popen', local_process))
            self.assertEqual(main(control.command), 2)
            self.assertEqual(verify_archive(control.root)['presentation']['kind'], 'qualification')
            request = control.root / 'launch/debian/request.json'
            original_request = request.read_bytes()
            failed_observation = read_json(request.with_name('state.json'))
            self.assertEqual(failed_observation['status'], 'unavailable')
            self.assertTrue(failed_observation['lock_retained'])
            first = read_json(control.root / 'reports/1/results.json')
            first_states = {host: read_json(control.root / 'launch' / host / 'state.json') for host in control.identities}
            self.assertEqual((first['counts']['PASS'], first['counts']['MISSING']), (10, 1), first_states)
            status = main(['collect', '--config', 'site.toml', '--round', control.root.name, '--no-wait'])
            states = {host: read_json(control.root / 'launch' / host / 'state.json') for host in control.identities}
            self.assertEqual(status, 0, states)
            self.assertEqual(request.read_bytes(), original_request)
            published = control.root / 'reports/2'
            results = read_json(published / 'results.json')
            self.assertEqual(results['counts'], {'PASS': 11, 'FAIL': 0, 'BLOCKED': 0, 'INVALID': 0, 'MISSING': 0, 'planned': 11})
            by_host = Counter({host: 1 for host in control.identities})
            self.assertEqual(control.launches, by_host)
            self.assertEqual(released, by_host)
            self.assertEqual(trace, Counter({(host, tuple(command)): 1 for host in control.identities}))
            before = {path: path.read_bytes() for path in published.rglob('*') if path.is_file()}
            with patch.object(subprocess, 'Popen', side_effect=AssertionError('replay launched a process')):
                self.assertEqual(main(['report', '--round', control.root.name, '--output-root', str(control.root.parent)]), 0)
            self.assertEqual({path: path.read_bytes() for path in published.rglob('*') if path.is_file()}, before)
            for call in network:
                call.assert_not_called()

    def test_package_workers_recover_lost_launch_reply_in_the_same_command(self):
        self.package_workers(late=False)

    def test_package_deadline_then_late_and_duplicate_delivery(self):
        self.package_workers(late=True)

    def test_package_prerequisites_capacity_and_product_failure_remain_independent(self):
        self.package_workers(late=False, mixed=True)

    def test_package_integrity_worker_crash_and_script_error_are_distinct(self):
        self.package_workers(late=False, damaged=True)

    def package_workers(self, *, late, mixed=False, damaged=False):
        program = [sys.executable, '-I', '-S', '-B', '-c', 'print("fixture ready")']
        identifier = 'fixture-output'
        expected = {'exit': 0, 'output': 'fixture ready\n'}
        started = datetime.now(timezone.utc)
        trace, released = Counter(), Counter()
        guard = Lock()
        popen = subprocess.Popen

        from lurker_lab.suites.planning.qa_catalog import qa_catalog
        base, rows = qa_catalog(cases=["S01"])
        recipes, selected = {}, []
        for row in rows:
            if row['id'] != 'S01':
                continue
            # One inert command per assigned package. No installation in this control.
            row = row | {'requires': []}
            recipe = base['recipes'][row['recipe_sha256']] | {
                'requires': [], 'artifact_kind': 'package',
                'assertions': [{'id': identifier, 'comparison': 'exact', 'expected': expected}]}
            digest = hashlib.sha256(json_bytes(recipe)).hexdigest()
            recipes[digest] = recipe
            selected.append(row | {'recipe_sha256': digest, 'assertions': [identifier]})

        def catalog(**kwargs):
            return base | {'recipes': recipes}, selected

        def run_host(_frozen, _host, _identity, job, request):
            path, digest = request
            self.assertEqual(sha256_file(path), digest)
            if damaged and _host.id == "gentoo":
                return {"status": "stopped"}
            result = worker.execute(read_json(path), private_directory(job))
            if damaged:
                bundle = Path(result["bundle"])
                inventory = bundle / "host.json"
                current = read_json(inventory)
                receipt, = (bundle / "cases").glob("*.json")
                if _host.id == "archlinux":
                    atomic_bytes(inventory, inventory.read_bytes()[:-1] + b" ")
                elif _host.id == "ubuntu":
                    atomic_json(inventory, current | {"host": "debian"})
                elif _host.id == "dragonflybsd":
                    atomic_bytes(inventory, b'{"schema":1,' + inventory.read_bytes()[1:])
                elif _host.id == "fedora":
                    atomic_json(inventory, current | {"product_commit": "a" * 40})
                elif _host.id == "netbsd":
                    atomic_json(receipt, read_json(receipt) | {"steps": []})
                elif _host.id == "freebsd":
                    receipt.unlink()
                if _host.id in {"ubuntu", "dragonflybsd", "fedora", "netbsd", "freebsd"}:
                    manifest = publish_manifest(bundle, result["round"], _host.id, current["plan_sha256"])
                    result["manifest_sha256"] = manifest.manifest_sha256
            self.assertFalse(result['lock_retained'])
            return {'status': 'terminal', 'result': result}

        def run_case(case, context):
            inputs = context['inputs']
            if damaged and context["identity"].host_id == "openbsd":
                raise RuntimeError("controlled worker script exception")
            if mixed and context["identity"].host_id == "fedora":
                case.check(identifier, {"exit": 1, "output": "failed fixture"})
                return
            case.command(identifier, program, inputs.source, inputs.environment,
                         observe=lambda result: {'exit': result['exit'], 'output': Path(result['log']).read_text()})

        def simulate_child(case, operation, resources, *, commands):
            # The console models eleven hosts in threads. Keep the command channel
            # and shared launch counter without forking the threaded coordinator.
            from lurker_lab.suites.executor import command_child, drive_commands
            self.assertTrue(commands)
            parent, child = socket.socketpair()
            with parent, child:
                runner = Thread(target=command_child, args=(child, case.work, case.plan["deadline"]))
                runner.start()
                try:
                    return drive_commands(case, parent, operation)
                finally:
                    parent.close()
                    runner.join(5)
                    self.assertFalse(runner.is_alive())

        withheld = {'netbsd'} if late else set()
        cutoff = started + timedelta(hours=12, seconds=-60)
        with self.console_round(started, lambda: cutoff, withheld.__contains__,
                                run_host, catalog, drop_launch_reply='debian', qualification=True, package=True) as control, ExitStack() as context:
            context.enter_context(patch('lurker_lab.suites.executor.supervise', simulate_child))
            if mixed:
                context.enter_context(patch("lurker_lab.suites.coordinator.resolve",
                    lambda ssh: {"python": None if ssh.host.id == "ubuntu" else sys.executable}))
                context.enter_context(patch.object(worker, "required_capabilities", lambda _: {"fixture-driver"}))
                context.enter_context(patch.object(worker, "required_tools", lambda _: {"fixture-reader"}))

            def capacity(_roots, job, _environment, host, _recipe):
                if mixed and host == "openbsd":
                    from lurker_lab.common.capacity import allocation_capacity, RESERVE
                    with patch("lurker_lab.common.capacity.volume", return_value={
                            "filesystem_device": 5, "free_bytes": RESERVE}):
                        return allocation_capacity({"scratch": (job, 1)}) | {"admission_enforced": True}
                return {"ready": True, "admission_enforced": True}

            def observe(_host, _profile, identity, _roots, *_args):
                self.assertIsNone(_profile)
                self.assertFalse(_args[-1])
                self.assertFalse({"git", "cargo", "rustc"}.intersection(_args[-3]))
                driver = "missing" if mixed and _host.id == "gentoo" else "ready"
                tools = {'python': sys.executable}
                return {'ready': True, 'issues': [], 'capabilities': [{'id': k, 'status': driver} for k in _args[-2]], 'tools': [], 'selected': tools,
                        'environment': {'HOME': identity.home, 'PATH': '/usr/bin:/bin'},
                        'tool_ready': dict.fromkeys(_args[-3], not (mixed and _host.id == 'opensuse'))}

            def release(host):
                with guard:
                    released[host] += 1

            def host_lock(_transport, identity, token, _round):
                return SimpleNamespace(acquire=lambda: {'token': token}, release=lambda: release(identity.host_id))

            command = program if platform.system() != 'OpenBSD' else [*program[:5], OPENBSD_COMMAND_START, *program]
            home_to_host = {identity.home: host for host, identity in control.identities.items()}

            def local_process(argv, *args, **kwargs):
                if argv == command:
                    env = kwargs['env']
                    host = home_to_host[env['HOME']]
                    self.assertEqual(set(env), {'HOME', 'PATH', 'TMPDIR', 'LC_ALL', 'LANG', 'TZ', 'TERM'})
                    self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
                    with guard:
                        trace[(host, tuple(argv))] += 1
                else:
                    self.assertIn(argv[0], {'/bin/ps'}, argv)
                return popen(argv, *args, **kwargs)

            context.enter_context(patch.dict(os.environ, {'PATH': '/usr/bin:/bin', 'HOME': str(control.root.parents[2]),
                                                          'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                                                          'GIT_ALLOW_PROTOCOL': 'file'}, clear=True))
            network = [context.enter_context(patch.object(socket.socket, name, side_effect=AssertionError('unexpected network call')))
                       for name in ('connect', 'connect_ex', 'sendto')]
            native = {'native_identity': lambda host: control.identities[host.id], 'HostLock': host_lock,
                      'tools_identity': fixtures.tool_identity, 'observe_inputs': observe,
                      'checkout_source': unittest.mock.Mock(side_effect=AssertionError('QA checkout')), 'execute_case': run_case,
                      'case_capacity': capacity}
            for name, value in native.items():
                context.enter_context(patch.object(worker, name, value))
            context.enter_context(patch.object(subprocess, 'Popen', local_process))
            from lurker_lab.suites.reports.publication import publish_snapshot
            from lurker_test_suites.history import Run

            indexed = Run(control.site, control.root.name)

            def before_publication(*args, **kwargs):
                self.assertFalse((indexed.directory / "finished.json").exists())
                job = indexed.detail("debian")
                self.assertEqual((job["status"], job["host_status"]), ("collecting", "passed"))
                self.assertIn("/hosts/debian/", job["report"])
                case, = (row for row in job["cases"] if not row["operation"])
                self.assertTrue(indexed.case_log("debian", case["key"]).startswith(case["key"] + "\n"))
                if mixed:
                    self.assertEqual(indexed.detail("fedora")["host_status"], "failed")
                    self.assertIn("Python", indexed.detail("ubuntu")["message"])
                if damaged:
                    self.assertEqual(indexed.detail("freebsd")["cases"], [])
                return publish_snapshot(*args, **kwargs)

            with patch("lurker_lab.suites.coordinator.publish_snapshot", before_publication):
                status = main(control.command)
            states = {host: read_json(control.root / 'launch' / host / 'state.json') for host in control.identities}
            self.assertEqual({job["host"] for job in indexed.jobs()}, set(HOST_IDS))
            debian = indexed.detail("debian")
            self.assertEqual(debian["status"], "passed")
            self.assertNotIn("host_status", debian)
            self.assertTrue(debian["log"])
            self.assertTrue(all(line.startswith("debian ") for line in debian["log"]))
            case, = (row for row in debian["cases"] if not row["operation"])
            self.assertEqual(case["status"], "PASS")
            self.assertTrue(indexed.case_log("debian", case["key"]).startswith(case["key"] + "\n"))
            published = control.root / 'reports/1'
            self.assertEqual(control.downloads['transfer-debian.tar.gz'], 2)
            transfer, = (control.root / 'incoming/debian').iterdir()
            self.assertEqual(read_json(transfer / 'progress.json')['attempts'], 2)
            self.assertFalse(list(transfer.glob("*.tar.gz")))
            self.assertFalse((transfer / "bundle").exists())
            self.assertTrue((control.root / "hosts/debian").is_dir())
            roots = control.site.hosts["debian"].resolved_roots(control.identities["debian"].home)
            self.assertFalse((Path(roots["work_root"]) / control.root.name).exists())
            self.assertTrue((Path(roots["package_root"]) / BUILD / "debian/fixture.deb").is_file())
            self.control_trace = {
                "input_sha256": sha256_file(control.root / "inputs.json"),
                "exit": status, "counts": read_json(published / "results.json")["counts"],
                "launches": dict(control.launches), "downloads": dict(control.downloads),
                "commands": [{"host": host, "argv": list(argv), "count": count}
                             for (host, argv), count in sorted(trace.items())],
                "outputs": {str(path.relative_to(published)): sha256_file(path)
                            for path in published.rglob("*") if path.is_file()}}
            if damaged:
                self.assertEqual(status, 2, states)
                results = read_json(published / "results.json")
                causes = {case["key"].split("/")[0]: case["reason"] for case in results["cases"]
                          if case["status"] == "ERROR"}
                # FreeBSD still claims a pass in its report after removal of the receipt.
                expected = dict.fromkeys(("archlinux", "ubuntu", "dragonflybsd", "fedora", "netbsd", "freebsd"),
                                         "RESULT_INTEGRITY_ERROR")
                expected.update(gentoo="WORKER_STOPPED", openbsd="script-error")
                self.assertEqual(causes, expected)
                self.assertEqual(results["counts"]["PASS"], 3)
                self.assertEqual(results["counts"]["FAIL"], 0)
                self.assertEqual(control.launches, Counter({host: 1 for host in HOST_IDS}))
                self.assertEqual(main(["report", "--round", control.root.name,
                                       "--output-root", str(control.root.parent)]), 2)
                return
            if mixed:
                self.assertEqual(status, 1, states)
                results = read_json(published / 'results.json')
                self.assertEqual(results["counts"], {"planned": 11, "PASS": 6, "FAIL": 1, "BLOCKED": 4,
                                                      "NOT RUN": 0, "RUNNING": 0, "NOT APPLICABLE": 0, "ERROR": 0})
                by_name = {case["key"].split("/")[0]: case for case in results["cases"]}
                self.assertIn("Python", by_name["ubuntu"]["detail"])
                self.assertEqual(by_name["fedora"]["first_step"], identifier)
                self.assertEqual(indexed.detail("ubuntu")["status"], "incomplete")
                failed_job = indexed.detail("fedora")
                self.assertEqual(failed_job["status"], "failed")
                self.assertTrue(failed_job["message"])
                self.assertIn(identifier, indexed.case_log("fedora", by_name["fedora"]["key"]))
                page = (published / 'report/index.html').read_text()
                for cause in ("fixture-reader", "fixture-driver", "case-storage-capacity"):
                    self.assertIn(cause, page)
                record, = (control.root / "hosts/openbsd").glob("*/evidence/*-capacity.json")
                space = read_json(record)["filesystems"]["5"]
                self.assertEqual(space["required_bytes"], space["free_bytes"] + 1)
                self.assertEqual(space["reserve_bytes"], space["free_bytes"])
                self.assertEqual(set(control.launches), set(HOST_IDS) - {"ubuntu"})
                self.assertEqual(set(host for host, _ in trace), set(HOST_IDS) - {
                    "ubuntu", "fedora", "gentoo", "opensuse", "openbsd"})
                native['checkout_source'].assert_not_called()
                self.assertEqual(main(["report", "--round", control.root.name,
                                       "--output-root", str(control.root.parent)]), 1)
                return
            if late:
                self.assertEqual(status, 2, states)
                first = read_json(published / 'results.json')
                self.assertEqual((first['counts']['PASS'], first['counts']['ERROR']), (10, 1))
                failed, = [row for row in first['cases'] if row['status'] == 'ERROR']
                self.assertEqual(failed['reason'], 'COLLECTION_TIMEOUT')
                self.assertTrue(failed['key'].startswith('netbsd/'))
                self.assertEqual(indexed.detail("netbsd")["status"], "incomplete")
                original = {path: sha256_file(path) for path in published.rglob('*') if path.is_file()}
                withheld.clear()
                cutoff += timedelta(seconds=61)
                args = ['collect', '--config', 'site.toml', '--round', control.root.name, '--no-wait']
                self.assertEqual(main(args), 0)
                self.assertEqual(main(args), 0)
                self.assertEqual({path: sha256_file(path) for path in published.rglob('*') if path.is_file()}, original)
                self.assertEqual(read_json(control.root / 'reports/2/results.json')['counts']['PASS'], 11)
                published = control.root / 'reports/3'
                self.assertEqual(indexed.detail("netbsd")["status"], "passed")
                self.assertEqual(Path(indexed.detail("netbsd")["report"]), published / "report/index.html")
                self.control_trace["late_outputs"] = {
                    str(path.relative_to(control.root)): sha256_file(path) for index in ("2", "3")
                    for path in (control.root / "reports" / index).rglob("*") if path.is_file()}
            else:
                self.assertEqual(status, 0, states)
            results = read_json(published / 'results.json')
            self.assertEqual(results['counts']['PASS'], 11)
            self.assertEqual(results['counts']['planned'], 11)
            self.assertEqual(len({case["key"] for case in results["cases"]}), 11)
            self.assertEqual(read_json(control.root / 'launch/debian/observation.json')['attempts'], 2)
            native['checkout_source'].assert_not_called()
            by_host = Counter({host: 1 for host in control.identities})
            self.assertEqual(control.launches, by_host)
            self.assertEqual(released, by_host)
            self.assertEqual(trace, Counter({(host, tuple(command)): 1 for host in control.identities}))
            before = {path: path.read_bytes() for path in published.rglob('*') if path.is_file()}
            with patch.object(subprocess, 'Popen', side_effect=AssertionError('replay launched a process')):
                self.assertEqual(main(['report', '--round', control.root.name, '--output-root', str(control.root.parent)]), 0)
            self.assertEqual({path: path.read_bytes() for path in published.rglob('*') if path.is_file()}, before)
            for call in network:
                call.assert_not_called()

    def test_collection_marks_each_damaged_input_invalid(self):
        started = datetime(2026, 12, 7, tzinfo=timezone.utc)
        expected_errors = {'archlinux': 'evidence bytes differ from the verified manifest',
                           'debian': 'differs from the frozen plan: host',
                           'dragonflybsd': 'duplicate JSON key schema', 'fedora': 'differs from the frozen plan: product_commit'}

        def damaged_host(frozen, host, identity, job, request):
            state = self.passing_host_bundle(frozen, host, identity, job, request)
            if host.id not in expected_errors:
                return state
            result = state['result']
            bundle = Path(result['bundle'])
            path = bundle / 'host.json'
            report = read_json(path)
            if host.id == 'archlinux':
                original = path.read_bytes()
                atomic_bytes(path, original[:-1] + b' ')
                return state
            if host.id == 'debian':
                atomic_json(path, report | {'host': 'ubuntu'})
            elif host.id == 'dragonflybsd':
                atomic_bytes(path, b'{"schema":1,' + path.read_bytes()[1:])
            else:
                atomic_json(path, report | {'product_commit': '0' * 40})
            manifest = publish_manifest(bundle, result['round'], host.id, frozen['plan_sha256'])
            result['manifest_sha256'] = manifest.manifest_sha256
            return state

        with self.console_round(started, lambda: started + timedelta(days=7), lambda _host: False,
                                damaged_host, self.reduced_catalog) as control:
            self.assertEqual(main(control.pilot), 2)
            results = read_json(control.root / 'reports/1/results.json')
            self.assertEqual(results['verdict'], 'INCOMPLETE')
            self.assertEqual(results['counts'], {'PASS': 7, 'INVALID': 4, 'FAIL': 0, 'BLOCKED': 0, 'MISSING': 0, 'planned': 11})
            for host, error in expected_errors.items():
                with self.subTest(host=host):
                    result = read_json(control.root / 'reports/1/hosts' / host / 'results.json')
                    [case] = result['cases']
                    self.assertEqual((case['status'], case['reason']), ('INVALID', 'integrity'))
                    self.assertFalse((control.root / 'collection' / (host + '.json')).exists())
                    [event] = (control.root / 'quarantine' / host).iterdir()
                    record = read_json(event / ('rejected.json' if host == 'archlinux' else 'event.json'))
                    self.assertIn(error, record['error'] if host == 'archlinux' else record['reason'])

    def test_partial_pass_and_valid_failure_prefix_in_separate_rounds(self):
        started = datetime(2026, 12, 7, tzinfo=timezone.utc)

        def run_host(frozen, host, identity, job, request):
            state = self.passing_host_bundle(frozen, host, identity, job, request)
            if host.id != 'debian' and not (valid_failure and host.id == 'ubuntu'):
                return state
            result = state['result']
            bundle = Path(result['bundle'])
            [path] = (bundle / 'cases').iterdir()
            receipt = read_json(path)
            if host.id == 'ubuntu':
                evidence = 'evidence/driver.json'
                atomic_json(bundle / evidence, {'driver': 'control-storage-driver', 'available': False})
                receipt.update(status='BLOCKED', reason='setup', started=None, steps=[], evidence=[evidence])
                result['status'] = 'INCOMPLETE'
            else:
                receipt['steps'] = receipt['steps'][:1]
                if valid_failure:
                    receipt['steps'][0].update(observed=False, status='FAIL')
                    receipt.update(status='FAIL', reason='assertion')
                    result['status'] = 'FAIL'
            atomic_json(path, receipt)
            manifest = publish_manifest(bundle, result['round'], host.id, frozen['plan_sha256'])
            result['manifest_sha256'] = manifest.manifest_sha256
            return state

        variants = [(False, 2, {'PASS': 10, 'FAIL': 0, 'BLOCKED': 0, 'INVALID': 1}),
                    (True, 1, {'PASS': 9, 'FAIL': 1, 'BLOCKED': 1, 'INVALID': 0})]
        for valid_failure, exit_code, counts in variants:
            with self.subTest(valid_failure=valid_failure), \
                    self.console_round(started, lambda: started + timedelta(days=7), lambda _host: False,
                                       run_host, self.reduced_catalog) as control:
                self.assertEqual(main(control.pilot), exit_code)
                published = control.root / 'reports/1'
                total = read_json(published / 'results.json')
                self.assertEqual(total['counts'], counts | {'planned': 11, 'MISSING': 0})
                [debian] = read_json(published / 'hosts/debian/results.json')['cases']
                self.assertEqual((debian['status'], debian['reason'], debian['first_step']),
                                 ('FAIL', 'assertion', 'source-clean') if valid_failure else ('INVALID', 'integrity', None))
                if valid_failure:
                    [ubuntu] = read_json(published / 'hosts/ubuntu/results.json')['cases']
                    self.assertEqual((ubuntu['status'], ubuntu['reason'], ubuntu['first_step']), ('BLOCKED', 'setup', None))
                    [collected] = (control.root / 'hosts/ubuntu').iterdir()
                    self.assertFalse(read_json(collected / 'evidence/driver.json')['available'])

    @staticmethod
    def passing_host_bundle(frozen, host, identity, _job, _request):
        plan, plan_sha = frozen['plan'], frozen['plan_sha256']
        row = next(row for row in plan['plan'] if row['host'] == host.id)
        recipes = frozen['catalog']['recipes']
        assertions = recipes[row['recipe_sha256']]['assertions']
        started = plan['created']
        source = load_json(frozen['files']['source.json'])
        artifact = {'name': 'product-source', 'kind': 'source', 'sha256': source['sha256'], 'bytes': source['bytes']}
        # Build only the fixed, local control data. The ordinary collector must
        # verify, transfer, ingest and render these bytes through its API.
        bundle = Path(host.resolved_roots(identity.home)['result_root']) / plan['round'] / host.id / 'bundle'
        bundle.mkdir(mode=0o700, parents=True)
        common = {'schema': 1, 'round': plan['round'], 'host': host.id, 'plan_sha256': plan_sha,
                  'started': started, 'ended': started}
        atomic_json(bundle / 'host.json', common | {'os': identity.system, 'release': identity.release, 'arch': identity.arch,
            'kernel': identity.release, 'boot_ids': [identity.boot], 'login_uid': identity.uid,
            'profile_sha256': load_profile(host.id)['sha256'], 'setup_sha256': hashlib.sha256(json_bytes(identity.record())).hexdigest(),
            'product_commit': plan['product_commit'], 'suite_commit': plan['suite_commit'], 'tools': [],
            'packages': [artifact], 'cleanup': 'clean', 'retained': []})
        steps = [{'id': item['id'], 'argv': [], 'exit': None, 'duration_ms': 0, 'expected': item['expected'],
                  'observed': item['expected'], 'status': 'PASS', 'log': None} for item in assertions]
        atomic_json(bundle / case_path(row['key']), common | {'key': row['key'], 'recipe_sha256': row['recipe_sha256'],
            'artifact_sha256': artifact['sha256'], 'status': 'PASS', 'reason': 'ok', 'duration_ms': 0, 'steps': steps,
            'cleanup': 'not-needed', 'evidence': []})
        manifest = publish_manifest(bundle, plan['round'], host.id, plan_sha)
        return {'status': 'terminal', 'result': {'status': 'PASS', 'round': plan['round'], 'host': host.id,
                                                 'manifest_sha256': manifest.manifest_sha256, 'bundle': str(bundle)}}
