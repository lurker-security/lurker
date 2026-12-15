import termios
import unittest

from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics, terminal_echo, terminal_prompt


class TerminalProtocolControls(unittest.TestCase):
    def test_only_complete_declared_prompt_can_start_a_submission(self):
        prompts = [b'Passphrase: ', b'Confirm passphrase: ']
        transcript = b'Passphrase: '
        for length in range(len(transcript) - 1):
            self.assertEqual(terminal_prompt(transcript[:length], 0, prompts, 0, None), ('waiting', 0))
        self.assertEqual(terminal_prompt(transcript, 0, prompts, 0, None), ('prompt', len(transcript)))
        transcript += b'\r\nConfirm passphrase: '
        self.assertEqual(terminal_prompt(transcript, 12, prompts, 1, None), ('prompt', len(transcript)))

    def test_authorization_prompts_take_priority_over_declared_password_text(self):
        for text in (b'[sudo] Passphrase: ', b'doas password: ', b'polkit password: ', b'authorization required: '):
            self.assertEqual(terminal_prompt(text, 0, [text], 0, None)[0], 'authorization-prompt')
            self.assertEqual(terminal_prompt(text, 0, [text], 0, 1)[0], 'authorization-prompt')

    def test_unknown_or_extra_credential_prompt_refuses(self):
        self.assertEqual(terminal_prompt(b'Password: ', 0, [b'Passphrase: '], 0, None)[0], 'unexpected-credential-prompt')
        self.assertEqual(terminal_prompt(b'Passphrase: ', 0, [b'Passphrase: '], 1, None)[0], 'unexpected-credential-prompt')
        self.assertEqual(terminal_prompt(b'Passphrase: ', 0, [b'Passphrase: '], 0, 1)[0], 'waiting')

    def test_display_escapes_do_not_hide_an_authorization_or_declared_prompt(self):
        self.assertEqual(terminal_prompt(b'\x1b]0;title\x07\x1b[31mPassphrase: \x1b[0m', 0, [b'Passphrase: '], 0, None),
                         ('prompt', len(b'Passphrase: ')))
        self.assertEqual(terminal_prompt(b'\x1b[31m[sudo]\x1b[0m Passphrase: ', 0, [b'Passphrase: '], 0, None)[0],
                         'authorization-prompt')

    def test_hidden_echo_must_remain_disabled_for_the_full_interval(self):
        self.assertEqual(terminal_echo(0, None, 0.5, 0), ('waiting', 0.5))
        self.assertEqual(terminal_echo(0, 0.5, 0.59, 0), ('waiting', 0.5))
        self.assertEqual(terminal_echo(0, 0.5, 0.61, 0), ('ready', 0.5))
        for flags in (termios.ECHO, termios.ECHONL, termios.ECHO | termios.ECHONL):
            self.assertEqual(terminal_echo(0, 0.5, 0.59, flags), ('waiting', None))
            self.assertEqual(terminal_echo(0, 0.5, 1, flags), ('terminal-echo-enabled', None))
        self.assertEqual(terminal_echo(0, None, 1, 0), ('terminal-echo-enabled', 1))

    def test_diagnostic_receipt_contains_only_declared_booleans(self):
        transcript = b'private-data\r\nstatus\r\nstatus\r\nunique\r\nprefix embedded suffix\r\n'
        result = terminal_diagnostics(transcript, {'substring': 'embedded', 'exact': {'line': 'embedded'},
                                                 'unique': {'line': 'unique'}, 'duplicate': {'line': 'status'}})
        self.assertEqual(result, {'substring': True, 'exact': False, 'unique': True, 'duplicate': False})
        self.assertTrue(all(type(value) is bool for value in result.values()))
        self.assertEqual(terminal_diagnostics(transcript, {}), {})

    def test_large_output_advances_only_after_inspecting_every_new_byte(self):
        transcript = b'x'*65536
        event, consumed = terminal_prompt(transcript, 0, [b'Passphrase: '], 0, None)
        self.assertEqual((event, consumed), ('waiting', len(transcript) - 512))
        self.assertEqual(terminal_prompt(transcript+b'\nPass', consumed, [b'Passphrase: '], 0, None)[0], 'waiting')
        self.assertEqual(terminal_prompt(transcript+b'\nPassphrase: ', consumed, [b'Passphrase: '], 0, None)[0], 'prompt')
        self.assertEqual(terminal_prompt(transcript+b'\n[sudo]'+b'y'*65536, consumed, [b'Passphrase: '], 0, None)[0],
                         'authorization-prompt')

    def test_split_large_display_title_does_not_hide_a_later_valid_prompt(self):
        transcript = b'header\n' + b'\x1b]0;' + b'x'*65536
        event, consumed = terminal_prompt(transcript, 0, [b'Passphrase: '], 0, None)
        self.assertEqual((event, consumed), ('waiting', 0))
        self.assertEqual(terminal_prompt(transcript+b'\x07Passphrase: ', consumed, [b'Passphrase: '], 0, None),
                         ('prompt', len(b'header\nPassphrase: ')))
