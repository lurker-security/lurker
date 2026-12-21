from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, call

from lurker_lab.suites.linux.linux_force_recovery import replacement_source, retire_replacement


class ReplacementRecovery(TestCase):
    def setUp(self):
        self.claim = dict(lock=dict(uid=501), gid=510, image='/private/image', source=None, profile=None)
        self.source = dict(device=20, inode=31, mode=0o100600, uid=501, gid=510, links=1, bytes=536870912)
        self.prepared = dict(claim=self.claim, state=dict(status='prepared', next_phase=0))
        self.closed = dict(claim=self.claim | dict(source=self.source, profile={'uuid': 'assigned'}),
                           state=dict(status='closed', next_phase=0, release=dict(kernel_loops=0, process_references=0)))
        self.retired = self.closed | dict(state=self.closed['state'] | dict(status='retired'))

    def test_both_completed_commands_and_an_independent_replacement_are_required(self):
        args = ['/usr/lib/lurker/bin/lurker', 'create', '--key-file', '/job/payload/keyfiles/original.bin',
                '/private/image', '--size=512MiB']
        created = dict(argv=args, log='/job/create/observed.log', status='completed', exit=0,
                       protocol_valid=True, retained=False, terminal_eof=True, prompts=0)
        forced = created | dict(argv=args[:2] + ['--force'] + args[2:], log='/job/force-closed/observed.log')
        published = dict(original=self.source | dict(inode=30), replacement=self.source, only_image_remains=True,
                         original_bytes_unchanged=True, rename_observed=False)
        check = lambda cmd, record: replacement_source(self.claim, Path('/job'), created, cmd, record)
        self.assertEqual(check(forced, published), self.source)
        for change in (dict(exit=1), dict(retained=True), dict(prompts=1), dict(argv=args), dict(terminal_eof=False)):
            with self.assertRaises(ValueError):
                check(forced | change, published)
        for change in (dict(only_image_remains=False), dict(original=self.source), dict(original_bytes_unchanged=False)):
            with self.assertRaises(ValueError):
                check(forced, published | change)

    def test_only_a_closed_replacement_can_retire(self):
        fixture = Mock(side_effect=[self.closed, self.retired])
        self.assertEqual(retire_replacement(fixture, self.prepared, self.prepared, self.source), self.retired)
        self.assertEqual(retire_replacement(fixture, self.prepared, self.retired, self.source), self.retired)
        self.assertEqual(fixture.call_args_list, [call('bind-source'), call('retire')])

    def test_no_retirement_after_file_or_journal_change(self):
        fixture = Mock()
        for change in (dict(claim=self.closed['claim'] | dict(source=self.source | dict(inode=32))),
                       dict(state=self.closed['state'] | dict(next_phase=1)),
                       dict(state=self.closed['state'] | dict(release=dict(kernel_loops=0, process_references=1)))):
            with self.assertRaises(ValueError):
                retire_replacement(fixture, self.prepared, self.closed | change, self.source)
        fixture.assert_not_called()


    def test_deferred_cleanup_rejects_an_extra_file_before_removal(self):
        import tempfile
        from lurker_lab.suites.linux.linux_force_recovery import keyfile_cleanup_program

        scope = {}
        exec(keyfile_cleanup_program().rsplit("print(", 1)[0], scope)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            keys = root / 'payload' / 'keyfiles'
            keys.parent.mkdir(mode=0o700)
            keys.mkdir(mode=0o700)
            for name in ('original.bin', 'clone.bin', 'extra'):
                (keys / name).write_bytes(bytes(32))
                (keys / name).chmod(0o600)
            self.assertFalse(scope['release_keyfiles'](root))
            (keys / 'extra').unlink()
            self.assertTrue(scope['release_keyfiles'](root))
            self.assertFalse(keys.parent.exists())
            self.assertTrue(scope['release_keyfiles'](root))
