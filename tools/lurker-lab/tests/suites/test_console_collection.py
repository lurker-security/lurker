"""Exercise the public console collector with eleven deterministic local SSH responses."""

from collections import Counter
from contextlib import ExitStack, contextmanager, redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
from io import StringIO
from pathlib import Path
import shlex
import subprocess
import sys
from threading import Lock
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.ssh import Identity
from lurker_lab.environment.profiles import load_profile
from lurker_lab.suites.bundles import load_json, publish_manifest
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.cli import main
from lurker_lab.suites.coordinator import PACK_REMOTE
from lurker_lab.suites.development_catalog import development_catalog
from lurker_lab.suites.evidence_transfer import pack_bundle
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.helper_recipe import helper_system
from lurker_lab.suites.planner import prepare_pilot
from test_handoff import setup_receipt
import test_planner as fixtures


class ConsoleCollectionControls(unittest.TestCase):
    @staticmethod
    def reduced_catalog(*args, **kwargs):
        catalog, rows = development_catalog(*args, **kwargs)
        selected = [row for row in rows if row['id'] == 'B01']
        recipes = {row['recipe_sha256']: catalog['recipes'][row['recipe_sha256']] for row in selected}
        return catalog | {'recipes': recipes}, selected

    @contextmanager
    def console_round(self, started, now, withhold, run_host, catalog):
        planner = fixtures.FrozenPilotPlannerTests()
        planner.setUp()
        self.addCleanup(planner.doCleanups)
        site = planner.site
        site.output_root.mkdir(mode=0o700)
        round_id = 'eleven-host-console-control'
        root = site.output_root / 'pilots' / round_id
        identities = {}
        for host in site.hosts:
            identity = Identity(host, helper_system(host), 'arm64' if host == 'macos' else 'x86_64',
                                'control', host, 'control', 1300, str(planner.fixture.root / ('control-' + host)),
                                hashlib.sha256(host.encode()).hexdigest(), 'control-boot-' + host, '/usr/bin/sudo')
            identities[host] = identity
            receipt = setup_receipt() | {'host_id': host, 'identity': identity.record(),
                                        'profile_sha256': load_profile(host)['sha256'],
                                        'prerequisites': {'report-runtime': {'python': sys.executable}}}
            atomic_json(site.output_root / 'setup/001/hosts' / host / 'receipt.json', receipt)

        launches, downloads, terminal = Counter(), Counter(), {}
        packed, prepared, lock = {}, {}, Lock()

        def prepare(*args, **kwargs):
            actual = prepare_pilot(*args, **kwargs, version=fixtures.tool_identity(), identifier=round_id)
            prepared.update(verify_archive(actual))
            return actual

        def job(transport, _python, _tools, _hash, action, job_root, *arguments):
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
            if current is None:
                return {'status': 'absent'}
            return {'status': 'running'} if withhold(identity.host_id) else current

        def pack(_python, code, args, *, timeout):
            self.assertEqual(code, PACK_REMOTE)
            _tools, _hash, bundle, remote, planned_round, host, plan_sha, manifest_sha = args
            archive = planner.fixture.root / ('transfer-' + host + '.tar.gz')
            with lock:
                if remote not in packed:
                    record = pack_bundle(bundle, archive, planned_round, host, plan_sha, manifest_sha)
                    packed[remote] = archive, record
                return SimpleNamespace(stdout=json_bytes(packed[remote][1]))

        def copy(argv, *, stdout, stderr, timeout):
            command, remote = shlex.split(argv[-1])
            self.assertEqual(command, '/bin/cat')
            self.assertIn(argv[-2], {host.ssh for host in site.hosts.values()})
            with lock:
                archive, record = packed[remote]
                downloads[archive.name] += 1
                self.assertEqual(sha256_file(archive), record['sha256'])
                stdout.write(archive.read_bytes())
            return SimpleNamespace(returncode=0, stderr=b'')

        with ExitStack() as context:
            patchers = {
                'lurker_lab.suites.cli.load_site': lambda _path: site,
                'lurker_lab.suites.planner.development_catalog': catalog,
                'lurker_lab.suites.planner.utc_now': lambda: started,
                'lurker_lab.suites.coordinator.prepare_pilot': prepare,
                'lurker_lab.suites.coordinator.inspect_hosts': lambda _hosts: (identities, {}),
                'lurker_lab.suites.coordinator.SSH': lambda host: SimpleNamespace(host=host, python=pack),
                'lurker_lab.suites.coordinator.HostLock': lambda *_args: SimpleNamespace(acquire=lambda: None),
                'lurker_lab.suites.coordinator.resolve': lambda _transport: {'python': sys.executable},
                'lurker_lab.suites.coordinator.transfer_file': lambda _transport, _python, path, target:
                    str(Path(target) / (sha256_file(path) + Path(path).suffix)),
                'lurker_lab.suites.coordinator.remote_job': job,
                'lurker_lab.suites.coordinator.utc_now': now,
                'lurker_lab.suites.coordinator.subprocess': SimpleNamespace(run=copy, PIPE=subprocess.PIPE, SubprocessError=subprocess.SubprocessError),
            }
            for target, value in patchers.items():
                context.enter_context(patch(target, value))
            context.enter_context(patch('lurker_lab.suites.fixtures.fetch_pinned', side_effect=OSError('offline control')))
            context.enter_context(redirect_stdout(StringIO()))
            pilot = ['pilot', '--config', 'site.toml', '--repo', str(planner.source), '--host', 'all']
            yield SimpleNamespace(pilot=pilot, root=root, identities=identities, launches=launches, downloads=downloads,
                                  git=planner.fixture.git)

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
            self.assertEqual(second['verdict'], 'PASS')
            self.assertEqual({path: path.read_bytes() for path in original}, original)
            self.assertEqual(control.launches, Counter({host: 1 for host in identities}))
            self.assertEqual(control.downloads['transfer-' + late_host + '.tar.gz'], 2)
            self.assertEqual(len(list((root / 'hosts' / late_host).iterdir())), 1)
            self.assertEqual(main(['report', '--round', round_id, '--output-root', str(root.parent), '--revision', '1']), 2)
            self.assertEqual(main(['report', '--round', round_id, '--output-root', str(root.parent)]), 0)

    @staticmethod
    def passing_host_bundle(frozen, host, identity, _job, _request):
        plan, plan_sha = frozen['plan'], frozen['plan_sha256']
        row = next(row for row in plan['plan'] if row['host'] == host.id)
        recipes = frozen['catalog']['recipes']
        assertions = recipes[row['recipe_sha256']]['assertions']
        started = plan['created']
        handoff = load_json(frozen['files']['setup/' + host.id + '.json'])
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
            'profile_sha256': handoff['receipt']['profile_sha256'], 'setup_sha256': handoff['sha256'],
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
