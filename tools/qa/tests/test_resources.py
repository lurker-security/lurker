"""Real executor and filesystem controls. No installed product is required."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import json_bytes, load_json, read_json
from lurker_lab.common.source import package_tools
from lurker_lab.common.transport.jobs import birth_signature
from lurker_lab.suites.cases import Case
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.interfaces.private_cleanup import grant_directories, private_payload
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.packages.retained_host import RELEASE_GRANTS, late_exit_program, recorded_grants
from lurker_lab.suites.resources import (CaseResources, commands_closed, release_recorded_trees, retained_grant,
                                         stopped_executor)


def confirm_exit(work, terminal):
    if terminal != {'stopped': True}:
        raise ValueError('The original process is still active')
    return work / 'incomplete'


class ResourceTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        key = key_for('debian', 'A01')
        recipe = dict(key=key, operation='cli-contract', timeout_seconds=2, cleanup='private-files-removed',
                      artifact_kind='installed', assertions=[assertion('exit', 0), assertion('cleanup-complete')])
        row = dict(host='debian', key=key, assertions=['exit', 'cleanup-complete'],
                   recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        plan = dict(schema=3, round='control', deadline=utc_text(utc_now() + timedelta(seconds=60)))
        self.case = Case(plan, row, recipe, '2' * 64, root / 'facts', root / 'cases', '3' * 64)
        self.work = self.case.work
        self.journal = self.work / 'resources.json'

    def execute(self, action):
        def procedure(case):
            grant_directories(case, 'home', 'tmp')
            with private_payload(case) as payload:
                (payload / 'secret-name').write_text('secret-bytes')
                action(case)
        return self.case.run(lambda case: execute_child(case, procedure), report_script_errors=True)

    def test_grant_tracks_the_current_executor_across_a_planned_reboot(self):
        case = self.case
        original = CaseResources(case, {'identity': SimpleNamespace(boot='first')})
        original.finish(complete=False, reboot=True)
        checkpoint = case.checkpoint()
        saved = read_json(self.journal)
        self.assertEqual((saved['phase'], saved['round'], saved['boot_id']), ('reboot', 'control', 'first'))
        self.assertEqual(saved['executor_pid'], os.getpid())
        self.assertEqual(saved['executor_started'], birth_signature(os.getpid(), 'UTC'))
        self.assertEqual(saved['deadline'], case.plan['deadline'])
        self.assertLessEqual(case.started, saved['updated'])
        resumed = Case(case.plan, case.planned, case.recipe, case.plan_sha256, case.result_root,
                       case.work.parent, checkpoint=checkpoint)
        with patch('lurker_lab.suites.resources.executor_started', return_value='second-start'):
            CaseResources(resumed, {'identity': SimpleNamespace(boot='second')})
        current = read_json(self.journal)
        self.assertEqual(current['owner'], saved['owner'])
        self.assertEqual(current['executor_started'], 'second-start')
        self.assertEqual((current['phase'], current['boot_id']), ('active', 'second'))
        self.assertLessEqual(saved['updated'], current['updated'])

    def test_expired_executor_requires_proof_of_exit_and_preserves_reboot(self):
        grant = CaseResources(self.case, {'identity': SimpleNamespace(boot='first')})
        record, plan = grant.record, self.case.plan
        with patch('lurker_lab.suites.resources.utc_now', return_value=utc_now() + timedelta(hours=1)):
            with self.assertRaisesRegex(ValueError, 'still present'):
                stopped_executor(record, plan, 'first')
            with patch('lurker_lab.suites.resources.birth_signature', return_value=''):
                with self.assertRaisesRegex(ValueError, 'uncertain'):
                    stopped_executor(record, plan, 'first')
            with patch('lurker_lab.suites.resources.birth_signature', return_value='a-new-process'):
                self.assertEqual(stopped_executor(record, plan, 'first'), 'pid-reused')
            with patch('os.kill', side_effect=ProcessLookupError):
                self.assertEqual(stopped_executor(record, plan, 'first'), 'expired')
        with patch('os.kill', side_effect=ProcessLookupError):
            self.assertEqual(stopped_executor(record, plan, 'first'), 'stopped')
        self.assertEqual(stopped_executor(record, plan, 'other'), 'boot-changed')
        for changed in (dict(round='wrong'), dict(deadline='wrong'), dict(executor_started=''), dict(phase='reboot')):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                stopped_executor(record | changed, plan, 'other')

    def helper_grant(self, recipe):
        row = dict(host=recipe['host'], key=recipe['key'], assertions=[s['id'] for s in recipe['assertions']],
                   recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        case = Case(self.case.plan, row, recipe, self.case.plan_sha256, self.case.result_root, self.work.parent)
        resources = CaseResources(case, {'state': {'installed': {'path': '/cli'}}})
        resources.helper_sessions()
        return resources

    def test_controller_sessions_include_both_sources_and_both_modes(self):
        from lurker_lab.suites.linux.linux_cross_mode import cross_mode_recipe
        from lurker_lab.suites.linux.linux_keyslot_payload import keyslot_payload_recipe
        from lurker_lab.suites.linux.linux_tagged_mount import tagged_mount_recipe

        for recipe, expected in (
                (keyslot_payload_recipe('debian', 'luks'), [('volume.img', 'mnt')]),
                (cross_mode_recipe('debian'), [('volume.hc', 'privileged'), ('volume.hc', 'unprivileged')]),
                (tagged_mount_recipe('debian'), [('target/volume.img', 'target/mnt'),
                                                  ('control/volume.img', 'control/mnt')])):
            with self.subTest(case=recipe['id']):
                resources = self.helper_grant(recipe)
                base = resources.case.work / 'payload'
                sessions = read_json(resources.path)['sessions']
                pairs = [(s['source'], s['mountpoint']) for s in sessions]
                self.assertEqual(pairs, [(str(base / source), str(base / point)) for source, point in expected])
                if len(pairs) == 2:
                    self.assertIsNone(resources.session_command(['/cli', 'mount', '/user', '/other']))
                    if pairs[0][0] == pairs[1][0]:
                        self.assertIsNone(resources.session_command(['/cli', 'close', pairs[0][0]]))
                    status, selected = resources.session_command(['/cli', 'mount', *pairs[1]])
                    resources.observe_session(status, session=selected)
                    self.assertEqual([s['status'] for s in resources.record['sessions']], ['assigned', 'open'])

    def test_guardian_paths_belong_to_the_assigned_freebsd_transaction(self):
        from lurker_lab.suites.freebsd.freebsd_guardian_file import freebsd_guardian_file_recipe
        from lurker_lab.suites.freebsd.freebsd_guardian_file_admin import FIXTURE_ROOT
        from lurker_lab.suites.freebsd.freebsd_guardian_storage import freebsd_guardian_storage_recipe

        for build, leaf in ((freebsd_guardian_file_recipe, 'mount'), (freebsd_guardian_storage_recipe, 'plain/mount')):
            resources = self.helper_grant(build('geli', 'btrfs'))
            session, = read_json(resources.path)['sessions']
            name = self.case.plan_sha256 + '/' + resources.binding['key']
            base = Path(FIXTURE_ROOT) / hashlib.sha256(name.encode()).hexdigest()[:32] / 'scratch'
            self.assertEqual((session['source'], session['mountpoint']), (str(base / 'work/vault.img'), str(base / leaf)))

    def test_abandoned_files_use_normal_release_only_after_command_exit(self):
        case = self.case
        resources = CaseResources(case, {'identity': SimpleNamespace(boot='first')})
        resources.private_files('cli-cleanup')
        payload = self.work / 'payload'
        grant = dict(job=self.work.parent.parent, host='debian', plan_sha256=case.plan_sha256,
                     key=case.planned['key'], recipe_sha256=case.planned['recipe_sha256'],
                     sha256=hashlib.sha256(self.journal.read_bytes()).hexdigest(), abandoned=(case.plan, 'first'))
        with self.assertRaisesRegex(ValueError, 'still present'):
            release_recorded_trees(**grant)
        with patch('os.kill', side_effect=ProcessLookupError):
            command = self.work / 'incomplete'
            command.mkdir()
            (command / 'intent.json').touch()
            with self.assertRaisesRegex(ValueError, 'unresolved command'):
                release_recorded_trees(**grant)
            self.assertTrue(payload.is_dir())
            (command / 'result.json').write_bytes(json_bytes(dict(exit=1, retained=False)))
            proof = release_recorded_trees(**grant)
            self.assertFalse(payload.exists())
            self.assertEqual(release_recorded_trees(**grant), proof)

    def test_abandoned_case_with_native_session_keeps_its_grant(self):
        case = self.case
        resources = CaseResources(case, {'identity': SimpleNamespace(boot='first')})
        resources.private_files('cli-cleanup')
        resources.record['sessions'] = [{'status': 'open'}]
        resources.save('active')
        with self.assertRaisesRegex(ValueError, 'native release'):
            release_recorded_trees(job=self.work.parent.parent, host='debian', plan_sha256=case.plan_sha256,
                                   key=case.planned['key'], recipe_sha256=case.planned['recipe_sha256'],
                                   sha256=hashlib.sha256(self.journal.read_bytes()).hexdigest(),
                                   abandoned=(case.plan, 'other'))
        self.assertTrue((self.work / 'payload').is_dir())

    def test_workload_receipt_is_not_a_second_command(self):
        root = self.work / 'mounted-write'
        root.mkdir(mode=0o700)
        intent = dict(phase='write', pid=os.getpid(), mount={'id': 5}, actions=['create'])
        claim = json_bytes(intent | dict(signature='original'))
        receipt = dict(phase='write', mount=intent['mount'], claim_sha256=hashlib.sha256(claim).hexdigest())
        (root / 'intent.json').write_bytes(json_bytes(intent))
        (root / 'claim.json').write_bytes(claim)
        self.assertFalse(commands_closed(self.work))
        for status in ('PASS', 'FAIL'):
            (root / 'result.json').write_bytes(json_bytes(receipt | dict(status=status)))
            self.assertTrue(commands_closed(self.work))
        (root / 'claim.json').write_bytes(json_bytes(intent | dict(signature='replacement')))
        self.assertFalse(commands_closed(self.work))

    def test_allocation_and_removal_run_only_in_the_executor(self):
        parent = os.getpid()
        original = Path.mkdir

        def mkdir(path, *args, **kwargs):
            if path.name in {'payload', 'home', 'tmp'}:
                self.assertEqual(os.getpid(), parent)
            original(path, *args, **kwargs)

        def action(case):
            record = read_json(self.journal)
            self.assertEqual(set(record['trees']), {'payload', 'home', 'tmp'})
            self.assertEqual(record['trees']['payload']['inode'], (self.work / 'payload').stat().st_ino)
            case.check('exit', 0)

        with patch.object(Path, 'mkdir', mkdir):
            result = self.execute(action)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(read_json(self.journal)['phase'], 'closed')
        self.assertFalse((self.work / 'payload').exists())
        for item in [self.journal, *(self.case.result_root / name for name in result['evidence'])]:
            self.assertNotIn(b'secret-', item.read_bytes())

    def test_crash_after_grant_releases_only_owned_files(self):
        result = self.execute(lambda case: os._exit(9))
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertFalse((self.work / 'payload').exists())
        self.assertFalse(self.case.retained)

    def test_group_timeout_fails_and_releases_the_private_grant(self):
        def launch(case):
            argv = [sys.executable, '-I', '-c', 'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)']
            case.command('exit', argv, case.work, {}, observe=lambda _: 0)

        result = self.execute(launch)
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('FAIL', 'timeout', 'clean'))
        command = read_json(self.work / 'exit/result.json')
        self.assertFalse(command['retained'])
        self.assertIsNone(command['exit'])
        self.assertFalse((self.work / 'payload').exists())
        with self.assertRaises(ProcessLookupError):
            os.kill(command['process']['pid'], 0)

    def interrupted_command(self):
        def launch(case):
            command = case.work / 'incomplete'
            command.mkdir()
            (command / 'intent.json').touch()
            os._exit(2)

        return self.execute(launch)

    def test_crash_after_command_intent_protects_files(self):
        result = self.interrupted_command()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(read_json(self.journal)['phase'], 'retained')
        self.assertTrue((self.work / 'payload' / 'secret-name').exists())

    def test_replacement_blocks_removal_of_all_trees(self):
        def replace(case):
            home = case.work / 'home'
            home.rename(case.work / 'original')
            home.mkdir(mode=0o700)
            (home / 'unrelated').touch()
            case.check('exit', 0)

        result = self.execute(replace)
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertTrue((self.work / 'home' / 'unrelated').exists())
        self.assertTrue((self.work / 'payload' / 'secret-name').exists())

    def test_partial_preparation_does_not_take_an_existing_path(self):
        (self.work / 'tmp').mkdir(mode=0o700)
        (self.work / 'tmp' / 'unrelated').touch()
        result = self.execute(None)
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertTrue((self.work / 'tmp' / 'unrelated').exists())

    def failed_removal(self):
        with patch('shutil.rmtree', side_effect=OSError):
            return self.execute(lambda case: case.check('exit', 8))

    def test_cleanup_failure_preserves_the_product_failure(self):
        result = self.failed_removal()
        self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'retained'))
        self.assertEqual([step['observed'] for step in result['steps']], [8])

    def recovery(self, *, interrupted=False):
        root = self.work.parent.parent
        name = 'evidence/' + self.case.prefix + '-resource-grant.json'
        stamp = read_json(root / 'facts' / name)
        files = {'host.json': {'retained': [self.case.prefix]}, name: stamp}
        if interrupted:
            files.pop(name)
            files['evidence/interruption.json'] = dict(current=read_json(self.work / 'claim.json'),
                                                        resources_sha256=stamp['sha256'])
        bundle = Mock(files=files, json=files.__getitem__)
        grant, = recorded_grants(bundle, dict(plan=[self.case.planned]), 'debian', root, self.case.plan_sha256)
        return grant

    def test_recovery_replays_the_pinned_tools_once_and_preserves_the_receipt(self):
        self.failed_removal()
        grant = self.recovery()
        self.assertEqual(grant, self.recovery(interrupted=True))
        root = self.work.parent.parent
        tools = root / 'tools.zip'
        packet = dict(tools=str(tools), tools_sha256=package_tools(tools)['sha256'], grants=[grant], after_boot=False)
        receipt = root / 'facts/cases' / (self.case.prefix + '.json')
        original = receipt.read_bytes()
        for _ in range(2):
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', RELEASE_GRANTS],
                                    input=json_bytes(packet), capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(load_json(result.stdout), [dict(sha256=grant['sha256'], released=True)])
            self.assertFalse((self.work / 'payload').exists())
            self.assertEqual(receipt.read_bytes(), original)
        (self.work / 'payload').mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            release_recorded_trees(**grant)
        self.assertTrue((self.work / 'payload').exists())

    def test_external_mount_needs_its_own_release_before_tree_removal(self):
        self.failed_removal()
        grant = self.recovery()
        record = read_json(self.journal)
        point = self.work.parent / 'short'
        point.mkdir(mode=0o700)
        for released in (False, True):
            record['bsd_mount'] = dict(path=str(point), released=released)
            data = json_bytes(record)
            self.journal.write_bytes(data)
            grant['sha256'] = hashlib.sha256(data).hexdigest()
            with self.assertRaisesRegex(ValueError, 'mount directory'):
                release_recorded_trees(**grant)
            self.assertTrue(point.is_dir())
        point.rmdir()
        self.assertTrue(release_recorded_trees(**grant)['released'])

    def test_recovery_requires_a_verified_recipient_release_and_no_replacement_home(self):
        self.failed_removal()
        grant = self.recovery()
        record = read_json(self.journal)
        home = self.work.parent / "ll-gr-example"
        home.mkdir(mode=0o700)

        def release(verified):
            record["recipients"] = dict(path=str(home), released=verified)
            data = json_bytes(record)
            self.journal.write_bytes(data)
            grant["sha256"] = hashlib.sha256(data).hexdigest()
            return release_recorded_trees(**grant)

        with self.assertRaisesRegex(ValueError, "recipient agents"):
            release(True)
        self.assertTrue(home.exists())
        home.rmdir()
        with self.assertRaisesRegex(ValueError, "recipient agents"):
            release(False)
        self.assertTrue((self.work / "payload").exists())
        self.assertTrue(release(True)["released"])
        home.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "recipient agents"):
            release(True)
        self.assertTrue(home.exists())

    def test_grant_check_does_not_release_the_files(self):
        self.failed_removal()
        grant = self.recovery()
        self.assertEqual(retained_grant(**grant), (self.work, read_json(self.journal)))
        self.assertTrue((self.work / 'payload/secret-name').exists())
        with self.assertRaises(ValueError):
            retained_grant(**(grant | {'sha256': '0' * 64}))

    def test_late_exit_rechecks_one_command_before_release(self):
        self.interrupted_command()
        grant = self.recovery()
        tools = self.work.parent.parent / 'tools.zip'
        packet = dict(tools=str(tools), tools_sha256=package_tools(tools)['sha256'], grants=[grant],
                      after_boot=False, terminal={'stopped': True})

        def check(release, **changes):
            code = late_exit_program(confirm_exit, release=release)
            return subprocess.run([sys.executable, '-I', '-S', '-B', '-c', code],
                                  input=json_bytes(packet | changes), capture_output=True, timeout=30)

        (self.work / 'incomplete').chmod(0o700)
        preflight = check(False)
        self.assertEqual(preflight.returncode, 0, preflight.stderr)
        for change in ({'after_boot': True}, {'terminal': {'stopped': False}}, {'grants': [grant, grant]}):
            self.assertNotEqual(check(True, **change).returncode, 0)
        another = self.work / 'another'
        another.mkdir()
        (another / 'intent.json').touch()
        self.assertNotEqual(check(True).returncode, 0)
        self.assertTrue((self.work / 'payload/secret-name').exists())
        (another / 'result.json').write_bytes(json_bytes(dict(retained=False, exit=0)))
        result = check(True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.work / 'payload').exists())
        self.assertEqual(read_json(self.journal)['phase'], 'retained')

    def test_wrong_case_or_incomplete_command_cannot_authorize_release(self):
        self.interrupted_command()
        grant = self.recovery()
        for change in ({}, {'host': 'fedora'}, {'plan_sha256': '0' * 64}, {'sha256': '0' * 64}):
            with self.assertRaises(ValueError):
                release_recorded_trees(**(grant | change))
        self.assertTrue((self.work / 'payload/secret-name').exists())
