"""Verify an installed BSD VeraCrypt file's passphrase refusal."""

import hashlib
import secrets

from .age_passphrase import terminal_check
from .bsd_veracrypt_filesystem import native_veracrypt_filesystem
from .bsd_veracrypt_keyfile import ROUTES, BSDVeraCryptKeyfile, admit_bsd_veracrypt_case
from .catalog import assertion, key_for


OPERATION = 'bsd-veracrypt-refusal'


def bsd_veracrypt_refusal_recipe(host):
    if host not in ROUTES:
        raise ValueError('Native VeraCrypt passphrase refusal requires an assigned BSD host')
    _, filesystem = ROUTES[host]
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'session-baseline-readable')]
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('created-source-owned'),
                   assertion('create-left-no-attachment')))
    for phase in ('write', 'verify'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-native-filesystem-match'), assertion(phase + '-payload-match'),
                       assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-released')))
        if phase == 'write':
            checks.extend(assertion(name) for name in ('wrong-terminal-protocol', 'wrong-passphrase-refused',
                                                        'wrong-session-absent', 'wrong-ciphertext-unchanged'))
    checks.extend((assertion('source-identity-stable'), assertion('cleanup-complete')))
    diagnostics = ({'authentication': 'VeraCrypt authentication failed.'} if host == 'dragonflybsd' else
                   {'password': 'Incorrect password.', 'password-or-format': 'Incorrect password or not a VeraCrypt volume'})
    return {'schema': 1, 'key': f'{host}/V04/veracrypt/{filesystem}/inner/file/mixed/cli/passphrase/aes/default',
            'id': 'V04', 'host': host, 'operation': OPERATION, 'suite': 'storage', 'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'filesystem': filesystem, 'private_diagnostics': {'wrong': diagnostics}}, 'assertions': checks}


class BSDVeraCryptRefusal(BSDVeraCryptKeyfile):
    payload_bytes = b'Lurker V04 native VeraCrypt passphrase proof.\n'

    def terminal(self, label, action, operands, secret):
        argv = [*self.sudo, self.binary, action, '--type', 'veracrypt', *map(str, operands)]
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if action == 'create' else ['Passphrase: ']
        result = self.case.private_terminal_operation(label, argv, self.case.work, self.environment, self.inputs,
                                                      prompts, [secret] * len(prompts), timeout_seconds=300)
        terminal_check(self.case, label + '-terminal-protocol', result)
        return result

    def exercise(self):
        case = self.case
        secret = secrets.token_urlsafe(24).encode('ascii')
        self.source.parent.mkdir(mode=0o700)
        created = self.terminal('create', 'create', ['--cipher', 'aes', self.source, '0.5'], secret)
        case.check('create-exit', created['exit'])
        self.original = self.source_record()
        case.check('created-source-owned', True)
        case.check('create-left-no-attachment', self.released('created'))
        original_filesystem = None
        for phase in ('write', 'verify'):
            opened = self.terminal(phase, 'mount', [self.source, self.mountpoint], secret)
            case.check(phase + '-exit', opened['exit'])
            self.volume = self.observe(phase + '-mounted')
            filesystem = native_veracrypt_filesystem(self, phase + '-filesystem', self.volume)
            case.add_evidence(phase + '-native-filesystem', filesystem)
            case.check(phase + '-native-filesystem-match', filesystem['filesystem'] == case.recipe['parameters']['filesystem']
                       and (original_filesystem is None or original_filesystem == filesystem))
            original_filesystem = filesystem
            digest = self.payload(self.volume, write=phase == 'write')
            case.add_evidence(phase + '-payload', {'sha256': digest})
            case.check(phase + '-payload-match', digest == hashlib.sha256(self.payload_bytes).hexdigest())
            case.check(phase + '-volume-before-close', self.observe(phase + '-before-close') == self.volume)
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-released', self.released(phase + '-closed'))
            self.volume = None
            if phase == 'write':
                before = self.image_hash()
                wrong = self.terminal('wrong', 'mount', [self.source, self.mountpoint], secret + b'Z')
                case.check('wrong-passphrase-refused', type(wrong['exit']) is int and wrong['exit'] > 0
                           and any(wrong['diagnostics'].values()))
                case.check('wrong-session-absent', self.released('wrong-closed'))
                after = self.image_hash()
                case.add_evidence('wrong-ciphertext', {'before': before, 'after': after})
                case.check('wrong-ciphertext-unchanged', before == after)
        case.check('source-identity-stable', self.source_record() == self.original)


def bsd_veracrypt_refusal_case(case, inputs, identity, state, owner):
    expected = bsd_veracrypt_refusal_recipe(identity.host_id)
    admit_bsd_veracrypt_case(case, identity, owner, expected)
    BSDVeraCryptRefusal(case, inputs, identity, state, owner).run()
