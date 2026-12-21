"""Reject recovery of ambiguous prompts. These controls never access a real process."""

from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_prompt_refusal import cancel_refusal, refusal_program, refused_format


class RejectedFormat(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / 'create'
        self.dir.mkdir(mode=0o700)
        self.image = str(self.dir / 'image')
        self.claim = dict(image=self.image, source=None, lock={'uid': 1000})
        self.result = dict(status='protocol-error', protocol_valid=False, prompts=0, terminal_eof=False,
                           retained=True, exit=None, protocol_error='storage-prompt-source-mismatch',
                           lease_retirement=dict(required=True, complete=False, observation=None),
                           argv=['/usr/lib/lurker/bin/lurker', 'create', self.image, '--size=512MiB'],
                           loop_proof_processes=[], log=str(self.dir / 'observed.log'),
                           guardian=dict(pid=100), process=dict(pid=101))
        for name, value in {
            'result': self.result, 'observation': self.result, 'guardian': self.result['guardian'],
            'child': self.result['process'], 'intent': dict(argv=self.result['argv'], storage_context=self.claim),
        }.items():
            (self.dir / (name + '.json')).write_text(json.dumps(value))

    def test_only_a_refused_format_without_credentials_matches(self):
        self.assertTrue(refused_format(self.result, self.image))
        for change in (dict(prompts=1), dict(exit=1), dict(protocol_error='deadline'), dict(status='timeout'),
                       dict(retained=False), dict(loop_proof_processes=[{}]), dict(terminal_eof=True),
                       dict(lease_retirement=None), dict(protocol_valid=True), dict(argv=['other'])):
            with self.subTest(**change):
                self.assertFalse(refused_format(self.result | change, self.image))
        self.assertFalse(refused_format(self.result, self.image + '1'))

    def test_login_create_must_have_no_input_or_dispatch(self):
        from lurker_lab.suites.linux.linux_prompt_refusal import refused_login_create
        record = self.result | dict(protocol_error='unexpected-credential-prompt', argv=[
            '/usr/lib/lurker/bin/lurker', 'create', '--method', 'veracrypt', '--cipher', 'aes',
            '--filesystem', 'ext4', self.image, '--size=512MiB'])
        del record['lease_retirement']
        self.assertTrue(refused_login_create(record, self.image))
        for change in (dict(prompts=1), dict(status='timeout'), dict(lease_retirement=None),
                       dict(argv=record['argv'] + ['--force']), dict(exit=1)):
            self.assertFalse(refused_login_create(record | change, self.image))

    def test_foreign_record_or_reused_identity_never_receives_input_or_signal(self):
        with (patch('lurker_lab.suites.linux.linux_prompt_refusal.check_formatter',
                    side_effect=[({'pid': 17}, {}), ({'pid': 18}, {})]),
              patch('os.pidfd_open', return_value=400, create=True),
              patch('os.close'), patch('signal.pidfd_send_signal', create=True) as send):
            for result in (self.result, self.result | dict(process=dict(pid=501))):
                with self.assertRaises(ValueError):
                    cancel_refusal(dict(result=result, claim=self.claim, sha256='a' * 64))
            send.assert_not_called()

    def test_recovery_reuses_the_native_idle_loop_rules(self):
        from lurker_lab.suites.linux.linux_prompt_recovery import inventory_program
        scope = {}
        exec(inventory_program().rsplit('print(', 1)[0], scope)
        before = dict(valid=True, devices=[], mounts=[])
        self.assertTrue(scope['storage_restored'](before, before))
        self.assertFalse(scope['storage_restored'](before, before | dict(mounts=[{'device': '7:9'}])))
        self.assertFalse(scope['storage_restored'](before, before | dict(devices=[{'name': 'new-disk'}])))

    def test_private_interpreter_can_load_the_observer_without_the_suite(self):
        source = refusal_program()
        self.assertLess(len(source.encode()), 128 * 1024)
        scope = {}
        exec(source.rsplit('\nprint(', 1)[0], scope)
        self.assertTrue(scope['refused_format'](self.result, self.image))
        for function in ('check_formatter', 'linux_process_identity', 'native_cryptsetup_tool',
                         'vault_stage', 'cryptsetup_create_policy', 'root_path'):
            self.assertIn(function, scope)


class PlainZfsRecovery(unittest.TestCase):
    def test_only_the_original_failed_backing_can_retire(self):
        import hashlib
        from lurker_lab.suites.linux.linux_prompt_recovery import backing_inputs

        key = 'ubuntu/V02/cryfs/zfs/backing/file-backed-dir/mixed/cli/passphrase/none/default'
        owner = dict(host_id='ubuntu', token='a' * 64)
        transaction = hashlib.sha256((owner['token'] + key).encode()).hexdigest()[:32]
        checks = ('installed-artifact-match', 'native-openzfs-tools-ready', 'pinned-inputs-match',
                  'native-inventory-readable')
        case = dict(key=key, steps=[dict(id=name, status='PASS') for name in checks]
                    + [dict(id='plain-zfs-backing', status='FAIL')])
        refusal = dict(schema=1, status='refused', problem='The OpenZFS pool has a different vdev path')
        command = dict(status='completed', exit=1, argv=['sudo', '-n', '--', '/usr/bin/python3.14'])
        resource = dict(kind='ubuntu-preferences-backing', reason='protocol', transaction=transaction)
        records = {'preferences-prepare-backing-command': command,
                   'preferences-storage-before': dict(valid=True),
                   'preferences-prepare-backing-observation': refusal,
                   'preferences-retire-backing-observation': refusal,
                   'retained-resources': dict(resources=[resource])}

        def evidence(identifier, name):
            self.assertEqual(identifier, 'V02')
            return records[name]

        self.assertEqual(backing_inputs(owner, case, evidence)[1],
                         dict(schema=1, action='retire', lock=owner, transaction=transaction))
        for wrong in (owner | dict(token='b' * 64), owner | dict(host_id='debian')):
            with self.assertRaises(ValueError):
                backing_inputs(wrong, case, evidence)
        for field, value in (('preferences-storage-before', dict(valid=False)),
                             ('preferences-retire-backing-observation', dict(status='retired')),
                             ('retained-resources', dict(resources=[resource, resource]))):
            with patch.dict(records, {field: value}), self.assertRaises(ValueError):
                backing_inputs(owner, case, evidence)
        case['steps'].append(dict(id='create', status='PASS'))
        with self.assertRaises(ValueError):
            backing_inputs(owner, case, evidence)
