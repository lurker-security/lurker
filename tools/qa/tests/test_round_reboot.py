import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.round_reboot import reboot_stage_name, run_reboot_case


class RoundRebootTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.job = Path('/private/native/job')
        before = Identity('freebsd', 'FreeBSD', 'amd64', '15.1-RELEASE', None, None, 1001,
                          '/home/test', '1' * 64, 'original boot', '/usr/local/bin/sudo')
        self.request = {'identity': before.record(), 'round': 'original-round', 'token': '2' * 32,
                        'tools_path': '/private/native/tools.zip', 'tools_sha256': '3' * 64}

    def test_interrupted_resume_observes_the_same_claim_without_relaunch(self):
        from lurker_lab.common.transport.ssh import RemoteError
        from lurker_lab.suites.round_reboot import continue_reboot_case
        host = SimpleNamespace(id='freebsd', allow_reboot=True, allow_hardware_stress_tests=False)
        key = 'freebsd/V10/veracrypt/ufs2/inner/file/mixed/cli/passphrase/aes/default'
        plan = {'schema': 3, 'round': 'round', 'plan': [{'key': key}], 'deadline': '2099-01-01T00:00:00Z'}
        state = {'result': {'case_key': key, 'checkpoint_schema': 2, 'host': host.id, 'round': plan['round']}}
        args = (self.root, None, host, {'job_root': str(self.job), 'bootstrap': 'python'}, self.request, state, plan)
        local = self.root / 'launch' / host.id / reboot_stage_name(key) / 'resume.json'
        local.parent.mkdir(parents=True, mode=0o700)
        atomic_json(local, self.request)
        digest = hashlib.sha256(local.read_bytes()).hexdigest()
        atomic_json(local.with_suffix('.launch.json'), {'request_sha256': digest})
        prefix = 'lurker_lab.suites.round_reboot.'
        replies = [RemoteError('lost'), {'status': 'running'}, {'status': 'terminal'}, {'status': 'absent'}]
        with patch(prefix + 'remote_job', side_effect=replies) as job, patch(prefix + 'time.sleep') as sleep:
            self.assertEqual(continue_reboot_case(*args, wait=True), {'status': 'terminal'})
            with self.assertRaisesRegex(ValueError, 'second launch'):
                continue_reboot_case(*args, wait=True)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [30, 60])
        self.assertEqual([(c.args[4], c.args[6]) for c in job.call_args_list], [('observe-claim', digest)] * 4)

    def test_multiple_reboots_preserve_execution_order_through_sorted_json(self):
        from lurker_lab.suites.worker import checkpoint_outcomes

        keys = ["B05", "A01", "S01", "V10-cryfs", "V10-cryptomator", "B06"]
        rows = [{"key": key} for key in keys]
        outcomes = dict.fromkeys(keys[:3], "PASS")
        for key in keys[3:5]:
            path = self.root / (key + ".json")
            atomic_json(path, {"outcomes": outcomes, "completed_keys": list(outcomes), "case_key": key})
            saved = read_json(path)
            self.assertNotEqual(list(saved["outcomes"]), list(outcomes))
            restored = checkpoint_outcomes(rows, saved)
            self.assertEqual(list(restored.items()), list(outcomes.items()))
            outcomes = restored
            outcomes[key] = "PASS"

    def test_checkpoint_keys_and_next_case_must_match_the_plan(self):
        from lurker_lab.suites.worker import checkpoint_outcomes

        rows = [{"key": key} for key in ("B05", "A01", "V10", "B06")]
        checkpoint = {"outcomes": {"A01": "FAIL", "B05": "PASS"}, "completed_keys": ["B05", "A01"], "case_key": "V10"}
        for changed in ({"case_key": "B06"}, {"completed_keys": ["A01", "B05"]},
                        {"outcomes": {"B05": "PASS", "B06": "PASS"}}, {"outcomes": {"B05": "PASS"}}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "checkpoint"):
                checkpoint_outcomes(rows, checkpoint | changed)

    def test_netbsd_v10_requires_the_original_per_case_checkpoint(self):
        from lurker_lab.suites.netbsd.netbsd_reboot_recipe import netbsd_reboot_recipe
        from lurker_lab.suites.round_reboot import continue_reboot_case

        host = SimpleNamespace(id='netbsd', allow_reboot=True, allow_hardware_stress_tests=False)
        key = netbsd_reboot_recipe()['key']
        plan = {'round': 'round', 'plan': [{'key': key}]}
        state = {'result': {'case_key': key, 'host': host.id, 'round': plan['round']}}
        args = (self.root, None, host, {'job_root': str(self.job), 'bootstrap': 'python'}, self.request, state, plan)
        with self.assertRaisesRegex(ValueError, 'unplanned reboot'):
            continue_reboot_case(*args, wait=False)
        state['result']['checkpoint_schema'] = 2
        with patch('lurker_lab.suites.round_reboot.remote_job', return_value={'status': 'absent'}) as observe:
            self.assertEqual(continue_reboot_case(*args, wait=False), state)
            self.assertEqual(observe.call_args.args[-2:], ('observe', str(self.job / reboot_stage_name(key))))

    def test_dragonfly_v10_continues_from_the_file_checkpoint(self):
        from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys
        from lurker_lab.suites.round_reboot import continue_reboot_case

        host = SimpleNamespace(id='dragonflybsd', allow_reboot=True, allow_hardware_stress_tests=False)
        key = next(key for key in reboot_scope_keys(host.id) if '/veracrypt/' in key)
        plan = {'round': 'round', 'plan': [{'key': key}]}
        state = {'result': {'case_key': key, 'host': host.id, 'round': plan['round']}}
        args = (self.root, None, host, {'job_root': str(self.job), 'bootstrap': 'python'}, self.request, state, plan)
        state['result']['checkpoint_schema'] = 2
        with patch('lurker_lab.suites.round_reboot.remote_job', return_value={'status': 'absent'}) as observe:
            self.assertEqual(continue_reboot_case(*args, wait=False), state)
            self.assertEqual(observe.call_args.args[-2:], ('observe', str(self.job / reboot_stage_name(key))))

    @patch('lurker_lab.suites.round_reboot.capture')
    @patch('lurker_lab.suites.round_reboot.HostLock')
    @patch('lurker_lab.suites.round_reboot.observe_new_boot')
    @patch('lurker_lab.suites.round_reboot.launch_locked_reboot')
    def test_veracrypt_resume_after_luks1_preserves_the_original_lock_and_never_relaunches(self, launch, boot, lock, capture):
        from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys

        host = SimpleNamespace(id='dragonflybsd', allow_reboot=True, allow_hardware_stress_tests=False)
        key = next(key for key in reboot_scope_keys(host.id) if '/veracrypt/' in key)
        original = self.request['identity'] | {'host_id': host.id, 'system': 'DragonFly', 'release': '6.5-DEVELOPMENT'}
        request = self.request | {'identity': original}
        before = original | {'boot': 'after LUKS1'}
        checkpoint = {'case_key': key, 'before': before}
        capture.return_value = 'original VeraCrypt probe'
        launch.side_effect = [{'status': 'running'}, {'status': 'stopped'}]
        confirmed = {'status': 'verified', 'after': before | {'boot': 'after VeraCrypt'}}
        boot.side_effect = [OSError('interruption'), confirmed]
        args = self.root, None, host, request, self.job, checkpoint
        with self.assertRaisesRegex(OSError, 'interruption'):
            run_reboot_case(*args)
        for _ in range(2):
            self.assertEqual(run_reboot_case(*args), {'status': 'PASS', 'boot': confirmed})
        capture.assert_called_once()
        self.assertEqual([call.kwargs for call in launch.call_args_list],
                         [{'launch': True, 'handoff': True}, {'launch': False, 'handoff': True}])
        for call in launch.call_args_list:
            self.assertEqual(call.args[2].boot, before['boot'])
            self.assertEqual(call.args[4]['boot'], original['boot'])
            self.assertEqual(call.args[4]['token'], self.request['token'])
            self.assertEqual(call.args[5], capture.return_value)

    @patch('lurker_lab.suites.round_reboot.capture')
    @patch('lurker_lab.suites.round_reboot.HostLock')
    @patch('lurker_lab.suites.round_reboot.observe_new_boot')
    @patch('lurker_lab.suites.round_reboot.launch_locked_reboot')
    def test_linux_round_observes_the_original_request_after_interruption(self, launch, boot, lock, capture):
        key = 'debian/V10/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default'
        host = SimpleNamespace(id='debian')
        before = self.request['identity'] | {'host_id':'debian', 'system':'Linux', 'release':'debian-kernel'}
        request = self.request | {'identity': before}
        checkpoint = {'case_key': key, 'before': before}
        original_probe = 'pinned Linux shutdown probe'
        stage = self.root / 'launch' / 'debian' / reboot_stage_name(key)
        stage.mkdir(parents=True, mode=0o700)
        atomic_json(stage / 'boot-intent.json', {'probe': original_probe})
        launch.return_value = {'status': 'stopped'}
        boot.return_value = {'status': 'verified', 'after': before | {'boot':'new boot'}}

        result = run_reboot_case(self.root, None, host, request, self.job, checkpoint)
        self.assertEqual(result, {'status':'PASS', 'boot':boot.return_value})
        self.assertEqual(run_reboot_case(self.root, None, host, request, self.job, checkpoint), result)
        capture.assert_not_called()
        launch.assert_called_once()
        self.assertEqual(launch.call_args.args[5:], (original_probe, str(self.job/(reboot_stage_name(key)+'-native'))))
        self.assertEqual(launch.call_args.kwargs, {'launch':False, 'handoff':True})

    def test_new_kernel_returns_the_checkpoint_without_launching_a_continuation(self):
        from lurker_lab.common.records import json_bytes
        from lurker_lab.suites.round_reboot import continue_reboot_case
        host = SimpleNamespace(id="debian", allow_reboot=True, allow_hardware_stress_tests=False)
        key = "debian/V10/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default"
        before = self.request["identity"] | dict(host_id=host.id, system="Linux", release="old")
        after = Identity(**(before | dict(boot="second", release="new")))
        request = self.request | dict(identity=before, plan_sha256="a"*64)
        data = json_bytes(dict(case_key=key, before=before, plan_sha256=request["plan_sha256"], token=request["token"]))
        stamp = hashlib.sha256(data).hexdigest()
        plan = dict(schema=3, round=request["round"], plan=[dict(key=key)], deadline="2099-01-01T00:00:00Z")
        terminal = dict(host=host.id, round=plan["round"], case_key=key, checkpoint_schema=2, checkpoint_sha256=stamp)
        transport = SimpleNamespace(run=lambda args: SimpleNamespace(stdout=data))
        prefix = "lurker_lab.suites.round_reboot."
        with (patch(prefix+"capture", return_value={}), patch(prefix+"launch_locked_reboot", return_value={"status":"stopped"}),
              patch(prefix+"observe_new_boot", return_value={"status":"blocked", "after":after.record()}),
              patch(prefix+"identify", return_value=after), patch(prefix+"remote_job") as job):
            state = continue_reboot_case(self.root, transport, host, dict(job_root=str(self.job), bootstrap="python"),
                                         request, dict(result=terminal), plan, wait=True)
        job.assert_not_called()
        self.assertEqual(state, dict(status="kernel-changed", after=after.record(), case_key=key,
                                     checkpoint_sha256=stamp, lock_retained=True))
