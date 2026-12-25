"""Reject recovery of ambiguous prompts. These controls never access a real process."""

from pathlib import Path
from types import SimpleNamespace
import json
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux import linux_open_refusal as opening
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

    def test_l03_requires_an_unchanged_source_and_no_input(self):
        job = self.dir.parent
        case = dict(key='fedora/L03/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default',
                    steps=[dict(id='open-write-completed', status='FAIL')])
        binary = '/usr/lib/lurker/bin/lurker'
        package = dict(files={binary[1:] + suffix: dict(sha256='a' * 64) for suffix in ('', '-helper')})
        claim = self.claim | dict(transaction='fixture', mountpoint='/private/mnt', profile=None)
        image = dict(uid=1000, gid=1000, device=1, inode=2, bytes=536870912, links=1, mode=0o100600)
        bound = dict(claim=claim | dict(source=image, profile={'test': True}),
                     state=dict(status='closed', next_phase=0, current_chain=None))
        result = self.result | dict(log=str(job / 'open-write/observed.log'),
                                    argv=[binary, 'mount', '--method', 'luks2', self.image, claim['mountpoint']])
        resources = [dict(pid=pid, kind=kind, reason='protocol', operation=str(job / 'open-write'))
                     for pid, kind in ((100, 'terminal-guardian'), (101, 'process'))]
        resources.append(dict(kind='installed-storage-fixture', operation=str(job), reason='protocol',
                              transaction='fixture'))

        def evidence(identifier, name):
            return {'storage-fixture-2-bind-source-observation': bound, 'open-write-terminal': result,
                    'retained-resources': dict(resources=resources)}[name]

        args = case, evidence, dict(claim=claim), job, package
        self.assertEqual(opening.open_inputs(*args)[0], bound)
        for change in (dict(prompts=1), dict(exit=0), dict(argv=['other']), dict(terminal_eof=True),
                       dict(protocol_error='deadline'), dict(retained=False), dict(process=dict(pid=4))):
            with self.subTest(change=change), patch.dict(result, change), self.assertRaises(ValueError):
                opening.open_inputs(*args)
        with patch.dict(image, uid=1001), self.assertRaises(ValueError):
            opening.open_inputs(*args)

    def test_reopen_must_match_the_closed_image_and_unanswered_terminal(self):
        job = self.dir.parent
        operation = job / 'open-append'
        case = dict(cleanup='retained', steps=[dict(id='open-append-completed', status='FAIL')])
        owner = dict(uid=1000, boot='boot')
        claim = dict(self.claim, lock=owner, transaction='tx', mountpoint='/private/mnt', profile=None, luks_format='tcrypt')
        source = dict(uid=1000, gid=1000, device=1, inode=2, bytes=536870912, links=1, mode=0o100600)
        chain = dict(loop=dict(loop='/dev/loop8'), mapper=dict(name='lurker_image_aaaabbbbcccc'))
        state = dict(status='closed', next_phase=1, current_chain=None, original_chain=chain,
                     release=dict(kernel_loops=0, process_references=0))
        bound = dict(claim=claim | dict(source=source, profile={'format': 'tcrypt'}), state=state)
        pending = dict(pid=105, original_start_ticks=5, authority='proc-start-ticks', boot='boot', original_absence='unconfirmed')
        result = dict(self.result, exit=-15, protocol_error='storage-prompt-proof-unavailable', loop_proof_processes=[pending],
                      log=str(operation / 'observed.log'), guardian=dict(pid=100, signature='linux:boot:1'),
                      process=dict(pid=101, signature='linux:boot:2'), argv=['/usr/lib/lurker/bin/lurker', 'mount',
                      '--method', 'veracrypt', '--mode', 'privileged', self.image, claim['mountpoint']])
        resources = [dict(item, kind=kind, operation=str(operation), reason='protocol') for kind, item in (
            ('terminal-guardian', result['guardian']), ('process', result['process']), ('native-loop-proof', pending))]
        resources.append(dict(kind='installed-storage-fixture', transaction='tx', reason='protocol', operation=str(job)))
        facts = {'storage-fixture-4-observe-close-write-observation': bound, 'open-append-terminal': result,
                 'retained-resources': dict(resources=resources)}
        args = case, lambda code, label: facts[label], dict(claim=claim), job
        prior, request = opening.reopen_inputs(*args)
        self.assertEqual(prior, bound)
        self.assertEqual(request['loop'], '/dev/loop8')
        for record, change in ((result, dict(prompts=1)), (result, dict(exit=0)), (pending, dict(boot='other')),
                               (state, dict(current_chain=chain)), (state, dict(next_phase=2)), (source, dict(uid=1001))):
            with patch.dict(record, change), self.assertRaises(ValueError):
                opening.reopen_inputs(*args)

        from lurker_lab.suites.linux.linux_lease_recovery import confirm_terminal_exit
        from lurker_lab.common.records import atomic_json
        operation.mkdir(mode=0o700)
        native = dict(result, log=str(operation / 'terminal.log'))
        del native['argv']
        context = dict(lock=owner, image=self.image, source=source, action='open-append')
        intent = dict(managed=True, argv=result['argv'], cwd=str(job), storage_context=context)
        for name, value in dict(intent=intent, result=native, observation=result, child=result['process'],
                                guardian=result['guardian']).items():
            atomic_json(operation / (name + '.json'), value)
        proof = operation / 'loop-proof-2'
        proof.mkdir(mode=0o700)
        lease = dict(helper=dict(pid=105, start_ticks=5), client=dict(pid=101, session=101, ppid=100))
        atomic_json(proof / 'stdout', dict(lease=lease, source=source, image=self.image, boot='boot', loop='/dev/loop8'))
        packet = dict(result=result, owner=owner, source=source, loop='/dev/loop8', release=False)
        with patch('lurker_lab.suites.linux.linux_process_identity.linux_original_process_absence',
                   return_value={'original_absent': True}) as absent:
            self.assertEqual(confirm_terminal_exit(job, packet), operation)
            with self.assertRaises(ValueError):
                confirm_terminal_exit(job, dict(packet, loop='/dev/loop9'))
            packet['release'] = True
            with self.assertRaises(FileNotFoundError):
                confirm_terminal_exit(job, packet)
            atomic_json(operation / 'eventual.json', dict(process=result['process'], exit=-15))
            self.assertEqual(confirm_terminal_exit(job, packet), operation)
            self.assertEqual(absent.call_args.args[0]['pid'], 100)
            absent.return_value = dict(original_absent=False)
            with self.assertRaises(ValueError):
                confirm_terminal_exit(job, packet)

    def test_inspection_cannot_interrupt_and_a_changed_reader_is_refused(self):
        self.assertNotIn('pidfd_send_signal', opening.reader_program(inspect_only=True))
        scope = {}
        exec(opening.reader_program().rsplit('\nprint(', 1)[0], scope)
        records = iter([dict(pid=3, start_ticks=5), dict(pid=3, start_ticks=6)])
        scope['blocked_reader'] = lambda _: next(records)
        with (patch('os.pidfd_open', return_value=11, create=True), patch('os.close') as close,
              patch('signal.pidfd_send_signal', create=True) as send):
            with self.assertRaisesRegex(ValueError, 'changed'):
                scope['interrupt_reader']({})
            send.assert_not_called()
            close.assert_called_once_with(11)

    def test_a_changed_fixture_never_dispatches_a_command(self):
        changed = dict(claim={'changed': True}, state=dict(status='closed', release={}))
        with (patch.object(opening, 'run') as run, self.assertRaises(ValueError)):
            opening.release_open(SimpleNamespace(output=self.dir), 'python', {}, None, dict(claim={}), changed)
        run.assert_not_called()

    def test_private_interpreter_can_load_the_observer_without_the_suite(self):
        source = refusal_program()
        self.assertLess(len(source.encode()), 128 * 1024)
        scope = {}
        exec(source.rsplit('\nprint(', 1)[0], scope)
        self.assertTrue(scope['refused_format'](self.result, self.image))
        for function in ('check_formatter', 'linux_process_identity', 'native_cryptsetup_tool',
                         'vault_stage', 'cryptsetup_create_policy', 'root_path'):
            self.assertIn(function, scope)


class RetiredVault(unittest.TestCase):
    def test_inventory_difference_requires_a_matching_retired_fixture_and_no_references(self):
        from lurker_lab.suites.linux.linux_prompt_recovery import retired_vault

        case = dict(key='archlinux/V01/veracrypt/xfs', cleanup='retained',
                    steps=[dict(id='native-inventory-restored', status='FAIL')])
        original = dict(transaction='tx', image='/image', source=None, profile=None)
        bound = original | dict(source={'inode': 2}, profile={'format': 'tcrypt'})
        closed = dict(status='closed', next_phase=3, current_chain=None)
        release = dict(kernel_loops=0, process_references=0)
        retired = dict(claim=bound, state=closed | dict(status='retired', release=release))
        path = '/proc/sys/fs/binfmt_misc'
        parent = dict(id=2, device='0:3', mountpoint=path, filesystem='autofs', source='systemd-1', root='/')
        child = dict(parent=2, mountpoint=path, filesystem='binfmt_misc', source='binfmt_misc', root='/',
                     device='0:53', options=['nodev', 'noexec', 'nosuid'])
        before = dict(valid=True, mounts=[parent], devices=[])
        data = {
            'storage-cleanup': dict(transaction='tx', retired=True, inventory_restored=False, close_attempted=False),
            'storage-fixture-9-verify-closed-observation': dict(claim=bound, state=closed),
            'storage-fixture-10-retire-observation': retired,
            'storage-after': before | dict(mounts=[parent, child]),
            'retained-resources': dict(resources=[dict(kind='installed-storage-fixture', transaction='tx',
                                                        reason='protocol', operation='/job')]),
        }

        def check():
            return retired_vault(case, Path('/job'), dict(claim=original), lambda _, key: data[key], before)

        self.assertEqual(check(), retired)
        for record, change in ((release, {'kernel_loops': 1}), (release, {'process_references': 1}),
                               (retired['state'], {'status': 'open'}), (child, {'parent': 7}),
                               (data['storage-after'], {'devices': [{'name': 'other'}]}), (original, {'image': '/other'})):
            with self.subTest(**change), patch.dict(record, change), self.assertRaises(ValueError):
                check()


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
