"""Use a frozen QA plan and a stopped process. Do not install or start the product."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Event
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.inventory import HOST_IDS, Host
from lurker_lab.common.layout import qa_directory
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.common.transport.guest_reboot import owner_record
from lurker_lab.common.transport.jobs import start_worker
from lurker_lab.common.transport.local import LocalTransport
from lurker_lab.suites.cases import Case
from lurker_lab.suites.inputs_transfer import unpack_inputs
from lurker_lab.suites.planning.execution_order import execution_order
from lurker_lab.suites.qa_planner import prepare_qa
from lurker_lab.suites.resources import CaseResources
from lurker_lab.suites.startup import acquire_for_test, settle_job
from release_fixture import BUILD, release
import test_planner
import test_worker


class LockTests(unittest.TestCase):
    def test_normal_launch_never_scans_old_cases(self):
        lock = Mock()
        acquire_for_test(lock, {}, {'schema': 3})
        lock.acquire.assert_called_once()
        lock.inspect.assert_not_called()

    def test_two_hosts_can_recover_from_the_same_round(self):
        plan = dict(schema=3, round='round-new', deadline='2026-12-31T00:00:00Z')
        ready, done = Barrier(2), Event()

        def start(host):
            lock = Mock()
            lock.identity.host_id = host
            lock.inspect.return_value = owner_record(lock.identity, 'a' * 32, 'round-old')
            lock.acquire.side_effect = [RuntimeError('busy'), 'acquired']
            ready.wait(timeout=5)
            return acquire_for_test(lock, dict(test_root=root), plan, site='site')

        def recover(*args):
            try:
                with collection_lock(Path(root) / 'launch'):
                    done.wait(timeout=0.25)
            finally:
                done.set()

        with TemporaryDirectory() as root, patch('lurker_lab.suites.startup.recover_previous', recover), \
             ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(start, ['ubuntu', 'fedora'])), ['acquired', 'acquired'])

    def test_only_previous_qa_work_on_the_same_host_enters_recovery(self):
        plan = dict(schema=3, round='round-next', deadline='2026-12-31T00:00:00Z')
        for name in HOST_IDS:
            lock = Mock()
            lock.identity.host_id = name
            roots = dict(test_root='/qa')
            grant = owner_record(lock.identity, 'a' * 32, 'pilot-old')
            with self.subTest(host=name), patch('lurker_lab.suites.startup.recover_previous') as settle:
                lock.acquire.side_effect = RuntimeError('busy')
                for owner in (None, grant | dict(operation='build-old'), grant | dict(operation='setup-old'),
                              grant | dict(operation=plan['round']), grant | dict(machine='different')):
                    lock.inspect.return_value = owner
                    with self.assertRaisesRegex(RuntimeError, 'busy'):
                        acquire_for_test(lock, roots, plan, site='site')
                settle.assert_not_called()
                lock.inspect.return_value = grant
                lock.acquire.side_effect = [RuntimeError('busy'), 'acquired']
                self.assertEqual(acquire_for_test(lock, roots, plan, site='site'), 'acquired')
                settle.assert_called_once_with(lock, grant, Path('/qa/pilots/pilot-old'), plan['deadline'], 'site')


class StartupTests(unittest.TestCase):
    def setUp(self):
        control = test_worker.NativeWorkerControlTests()
        control.setUp()
        self.addCleanup(control.doCleanups)
        site, identity = control.fixture.site, control.identity
        release(site.roots['package_root'], ['debian'])
        archive = prepare_qa(site, BUILD, pilot='debian', suites=('cli',), cases=('A01',),
                             version=test_planner.tool_identity())
        request = control.packet(archive)
        roots = Host(**request['host']).resolved_roots(identity.home)
        self.job = job = private_directory(qa_directory(roots, archive.name))
        facts = Path(roots['result_root']) / archive.name / 'debian/facts'
        atomic_json(job / 'request.json', request)
        claim = dict(token=request['token'], module='lurker_lab.suites.worker',
                     request_sha256=sha256_file(job / 'request.json'), tools_sha256=request['tools_sha256'])
        atomic_json(job / 'claim.json', claim)
        frozen = unpack_inputs(request['archive'], request['archive_sha256'], job / 'inputs')
        plan, recipes = frozen['plan'], frozen['catalog']['recipes']
        rows = execution_order(plan['plan'], recipes)
        admit, item, restore = rows[0], rows[1], rows[-1]
        self.assertEqual([row['id'] for row in (admit, item, restore)], ['B05', 'A01', 'B06'])
        package = read_json(archive / 'packages.json')['debian'] | dict(host='debian', files={'bin': {}}, native={})

        def case(row):
            return Case(plan, row, recipes[row['recipe_sha256']], request['plan_sha256'], facts,
                        job / 'cases', package['sha256'])

        admission = case(admit)
        admission.add_evidence('package-inventory', package)
        admission.add_evidence('installation-mode', dict(sha256=package['sha256'], mode='verified-in-place'))
        for check in admission.recipe['assertions']:
            admission.check(check['id'], check['expected'])
        admission.finish()
        self.admission = facts / 'cases' / (admission.prefix + '.json')
        atomic_json(facts / 'evidence/preflight.json',
                    dict(environment=dict(HOME=identity.home, PATH='/usr/bin:/bin'), selected={}))
        atomic_json(job / 'temporary.json', None)
        atomic_json(job / 'progress.json', dict(host='debian', round=job.name, completed=1, current_key=item['key']))
        active = case(item)
        self.work = active.work
        pid = os.fork()
        if pid == 0:
            try:
                with collection_lock(job):
                    start_worker(job)
                    resources = CaseResources(active, {'identity': identity})
                    resources.private_files('cli-cleanup')
                os._exit(0)
            except BaseException:
                os._exit(1)
        self.assertEqual(os.waitpid(pid, 0), (pid, 0))
        self.owner = owner_record(identity, request['token'], job.name)
        self.arguments = job, self.owner, claim['request_sha256'], request['tools_sha256'], request['plan_sha256'], plan['deadline']
        self.enterContext(patch('lurker_lab.suites.worker.native_identity', return_value=identity))
        self.lock = self.enterContext(patch('lurker_lab.suites.startup.HostLock')).return_value
        self.lock.inspect.return_value = self.owner
        self.launcher = Mock(identity=identity, transport=LocalTransport())
        self.launcher.inspect.return_value = self.owner
        self.launcher.acquire.side_effect = [RuntimeError('busy'), 'acquired']
        self.roots, self.site, self.archive = roots, site, archive
        self.next = plan | dict(round='round-next')

    def test_stopped_worker_releases_only_its_grant_and_preserves_original_evidence(self):
        before = self.admission.read_bytes()
        files = dict(bytes_match=True, admin_owned=True)
        self.lock.release.side_effect = [RuntimeError('lost lock response'), None]
        with patch('lurker_lab.suites.packages.qa_install.existing_installation', return_value=({}, files)), \
             patch('lurker_lab.suites.packages.qa_install.installed_package_unchanged', return_value=files) as verify:
            with self.assertRaisesRegex(RuntimeError, 'lock response'):
                settle_job(*self.arguments)
            self.assertEqual(acquire_for_test(self.launcher, self.roots, self.next), 'acquired')
            proof = read_json(self.job / 'recovery/proof.json')
        verify.assert_called_once()
        self.assertEqual(proof['reason'], 'stopped')
        self.assertEqual(read_json(self.job / 'recovery/released.json'), proof)
        self.assertEqual(self.admission.read_bytes(), before)
        self.assertFalse((self.work / 'payload').exists())
        self.assertTrue((self.work / 'resources-released.json').exists())
        self.assertEqual(self.lock.release.call_count, 2)

    def test_published_hold_requires_existing_recovery_and_never_removes_files_directly(self):
        atomic_json(self.job / 'terminal.json', dict(status='FAIL', manifest_sha256='1' * 64, lock_retained=True))
        self.assertEqual(settle_job(*self.arguments), dict(action='recover', round=self.job.name))
        self.assertTrue((self.work / 'payload').is_dir())
        self.lock.release.assert_not_called()

    def dispatch(self):
        launch = private_directory(self.archive / 'launch/debian')
        request = read_json(self.job / 'request.json')
        atomic_json(launch / 'request.json', request)
        atomic_json(launch / 'dispatch.json', dict(request_sha256=self.arguments[2], job_root=str(self.job)))
        return launch, request

    def test_original_tools_without_startup_require_explicit_recovery(self):
        self.dispatch()
        inventory = self.archive / 'tools.json'
        tools = read_json(inventory)
        del tools['files']['suites/startup.py']
        atomic_json(inventory, tools)
        with patch('lurker_lab.suites.packages.retained_host.run') as run:
            command = f'./tools/lurker-test-suites/lurker_test.py recover --round {self.job.name} --host debian'
            with self.assertRaisesRegex(ValueError, command):
                acquire_for_test(self.launcher, self.roots, self.next, site=self.site)
            run.assert_not_called()

    def test_coordinator_requires_the_original_dispatch_and_uses_the_native_adapter_once(self):
        launch, request = self.dispatch()
        with patch('lurker_lab.suites.packages.retained_host.run',
                   return_value=dict(action='recover', round=self.job.name)) as run, \
             patch('lurker_lab.suites.cli.recover_host') as recover:
            result = acquire_for_test(self.launcher, self.roots, self.next, site=self.site)
            self.assertEqual(result, 'acquired')
            recover.assert_called_once_with(self.archive, self.site, 'debian')
            program, packet = run.call_args.args[2:4]
            self.assertEqual(packet['job']['owner'], self.owner)
            # Run the original archive in isolation. The live worker's lock must stop it.
            with collection_lock(self.job):
                blocked = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program],
                                         input=json_bytes(packet), capture_output=True, timeout=30)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn(b'another coordinator holds the collection lock', blocked.stderr)
            atomic_json(launch / 'request.json', request | dict(token='changed'))
            self.launcher.acquire.side_effect = RuntimeError('busy')
            with self.assertRaisesRegex(ValueError, 'dispatch changed'):
                acquire_for_test(self.launcher, self.roots, self.next, site=self.site)
            run.assert_called_once()

    def test_changed_package_keeps_the_lock_after_private_file_release(self):
        files = dict(bytes_match=False, admin_owned=True)
        with patch('lurker_lab.suites.packages.qa_install.existing_installation', return_value=({}, files)), \
             patch('lurker_lab.suites.packages.qa_install.installed_package_unchanged', return_value=files), \
             self.assertRaisesRegex(ValueError, 'restoration'):
            settle_job(*self.arguments)
        self.lock.release.assert_not_called()
        self.assertFalse((self.job / 'recovery/released.json').exists())

    def test_running_child_reboot_or_changed_claim_prevents_recovery(self):
        with collection_lock(self.job), self.assertRaisesRegex(ValueError, 'holds'):
            settle_job(*self.arguments)
        atomic_json(self.job / 'terminal.json', dict(status='reboot-pending'))
        with self.assertRaisesRegex(ValueError, 'reboot'):
            settle_job(*self.arguments)
        self.lock.inspect.return_value = self.owner | dict(token='2' * 32)
        with self.assertRaisesRegex(ValueError, 'lock'):
            settle_job(*self.arguments)
        self.assertTrue((self.work / 'payload').is_dir())
        self.lock.release.assert_not_called()
