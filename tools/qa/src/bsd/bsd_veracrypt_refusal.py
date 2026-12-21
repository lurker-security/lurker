"""Verify installed BSD VeraCrypt file refusal behavior."""

import hashlib
import os
from pathlib import Path
import secrets

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from .bsd_veracrypt_filesystem import native_veracrypt_filesystem
from .bsd_veracrypt_keyfile import ROUTES, BSDVeraCryptKeyfile, admit_bsd_veracrypt_case
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory


OPERATION = 'bsd-veracrypt-refusal'
DUPLICATES = ('duplicate-original', 'duplicate-hardlink')


def bsd_veracrypt_refusal_recipe(host, identifier='V04'):
    if host not in ROUTES or identifier not in {'V04', 'V05', 'V06'}:
        raise ValueError('Native VeraCrypt refusal requires an assigned BSD host')
    _, filesystem = ROUTES[host]
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'session-baseline-readable')]
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('created-source-owned'),
                   assertion('create-left-no-attachment')))
    for phase in ('write', 'verify'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-native-filesystem-match'), assertion(phase + '-payload-match')))
        if phase == 'write' and identifier == 'V05':
            checks.append(assertion('duplicate-fixture-ready'))
            for label in DUPLICATES:
                checks.extend(assertion(label + suffix) for suffix in ('-terminal-protocol', '-refused', '-source-stable'))
            checks.append(assertion('duplicate-leaves-retired'))
        elif phase == 'write' and identifier == 'V06':
            checks.extend(assertion(name) for name in ('busy-consumer-admitted', 'busy-terminal-protocol', 'busy-close-refused',
                                                        'busy-mount-and-payload-stable', 'busy-consumer-released'))
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-released')))
        if phase == 'write' and identifier == 'V04':
            checks.extend(assertion(name) for name in ('wrong-terminal-protocol', 'wrong-passphrase-refused',
                                                        'wrong-session-absent', 'wrong-ciphertext-unchanged'))
    checks.extend((assertion('source-identity-stable'), assertion('cleanup-complete')))
    diagnostics = ({'authentication': 'VeraCrypt authentication failed.'} if host == 'dragonflybsd' else
                   {'password': 'Incorrect password.', 'password-or-format': 'Incorrect password or not a VeraCrypt volume'})
    if identifier == 'V04':
        private_diagnostics = {'wrong': diagnostics}
    elif identifier == 'V05':
        from ..storage.storage_duplicate_recipe import TRACKED_SESSION
        held = 'Container has an active or recoverable BSD session; close it first.'
        private_diagnostics = {label: {'native-session-held': held} for label in DUPLICATES}
        private_diagnostics['duplicate-original']['tracked-session'] = TRACKED_SESSION
    else:
        private_diagnostics = {'busy': {'device-busy': 'Device busy', 'resource-busy': 'Device or resource busy'}}
    return {'schema': 1, 'key': f'{host}/{identifier}/veracrypt/{filesystem}/inner/file/mixed/cli/passphrase/aes/default',
            'id': identifier, 'host': host, 'operation': OPERATION, 'suite': 'storage', 'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'filesystem': filesystem, 'private_diagnostics': private_diagnostics}, 'assertions': checks}


class BSDVeraCryptRefusal(BSDVeraCryptKeyfile):
    payload_bytes = b'Lurker native VeraCrypt refusal proof.\n'

    def terminal(self, label, action, operands, secret, *, backend='veracrypt'):
        argv = [*self.sudo, self.binary, action, '--method', backend, *map(str, operands)]
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if action == 'create' else ['Passphrase: ']
        result = self.case.private_terminal_operation(label, argv, self.case.work, self.environment, self.inputs,
                                                      prompts, [secret] * len(prompts), timeout_seconds=300)
        terminal_check(self.case, label + '-terminal-protocol', result)
        return result

    def busy(self, digest):
        case = self.case
        original = open_mount_directory(os.getcwd())
        try:
            mounted = open_mount_directory(self.mountpoint)
            try:
                os.fchdir(mounted)
                try:
                    root = mount_root_metadata(os.fstat(mounted))
                    held = (os.getcwd() == self.mountpoint and mount_root_metadata(os.stat('.')) == root
                            and root['uid'] == self.identity.uid and self.observe('busy-before') == self.volume)
                    case.add_evidence('busy-consumer', {'pid': os.getpid(), 'root': root, 'cwd_is_owned_mount': held})
                    case.check('busy-consumer-admitted', held)
                    result = case.private_operation('busy', self.close_argv(), case.work, self.environment,
                                                    self.inputs, timeout_seconds=90)
                    terminal_check(case, 'busy-terminal-protocol', result)
                    case.check('busy-close-refused', type(result['exit']) is int and result['exit'] > 0
                               and any(result['diagnostics'].values()))
                    observed = {}
                    step = 'native-mount'
                    try:
                        observed['mount_matches'] = self.observe('busy-after') == self.volume
                        step = 'held-directory'
                        observed['root_matches'] = (mount_root_metadata(os.fstat(mounted)) == root
                                                    and mount_root_metadata(os.stat('.')) == root)
                        if observed['mount_matches'] and observed['root_matches']:
                            step = 'payload-reopen'
                            observed['payload_sha256'] = self.payload(self.volume, write=False)
                    except OSError as error:
                        observed.update(operation=step, native_errno=error.errno,
                                        leaf=Path(error.filename).name if error.filename else None)
                    case.add_evidence('busy-after-refusal', observed)
                    case.check('busy-mount-and-payload-stable', observed == {
                        'mount_matches': True, 'root_matches': True, 'payload_sha256': digest})
                finally:
                    os.fchdir(original)
            finally:
                os.close(mounted)
            released = mount_root_metadata(os.stat('.')) == mount_root_metadata(os.fstat(original))
        finally:
            os.close(original)
        case.check('busy-consumer-released', released)

    def duplicate(self, digest):
        case = self.case
        alias = self.source.with_name('duplicate-source')
        other = Path(self.mountpoint).with_name('duplicate-mount')
        other.mkdir(mode=0o700)
        os.link(self.source, alias, follow_symlinks=False)
        identity = self.original | {'links': 2}
        retired = False
        current = None
        try:
            current = self.inventory('duplicate-before')
            case.check('duplicate-fixture-ready', current.get('valid') is True and not os.path.ismount(other)
                       and self.observe('duplicate-source', alias=alias) == self.volume)
            for label, source in zip(DUPLICATES, (self.source, alias), strict=True):
                argv = [*self.sudo, self.binary, 'mount', '--method', 'veracrypt', str(source), str(other)]
                result = case.private_operation(label, argv, case.work, self.environment, self.inputs, timeout_seconds=90)
                terminal_check(case, label + '-terminal-protocol', result)
                case.check(label + '-refused', type(result['exit']) is int and result['exit'] > 0
                           and any(result['diagnostics'].get(key) is True
                                   for key in case.recipe['parameters']['private_diagnostics'][label]))
                after = self.inventory(label + '-preserved')
                case.check(label + '-source-stable', after == current and not os.path.ismount(other)
                           and self.observe(label + '-after', alias=alias) == self.volume
                           and self.payload(self.volume, write=False) == digest)
        finally:
            if (not case.retained and current is not None and not os.path.ismount(other)
                    and self.inventory('duplicate-retire-check', cleanup=True) == current
                    and self.observe('duplicate-retire-source', cleanup=True, alias=alias) == self.volume
                    and storage_source_record(alias.lstat()) == identity
                    and self.source_record(links=2) == identity):
                alias.unlink()
                other.rmdir()
                retired = self.source_record() == self.original and not alias.exists() and not other.exists()
        case.check('duplicate-leaves-retired', retired)

    def exercise(self):
        case = self.case
        secret = secrets.token_urlsafe(24).encode('ascii')
        self.source.parent.mkdir(mode=0o700)
        created = self.terminal('create', 'create', ['--cipher', 'aes', self.source, '--size=512MiB'], secret)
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
            if phase == 'write' and case.recipe['id'] == 'V05':
                self.duplicate(digest)
            elif phase == 'write' and case.recipe['id'] == 'V06':
                self.busy(digest)
            case.check(phase + '-volume-before-close', self.observe(phase + '-before-close') == self.volume)
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-released', self.released(phase + '-closed'))
            self.volume = None
            if phase == 'write' and case.recipe['id'] == 'V04':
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
    expected = bsd_veracrypt_refusal_recipe(identity.host_id, case.recipe['id'])
    admit_bsd_veracrypt_case(case, identity, owner, expected)
    BSDVeraCryptRefusal(case, inputs, identity, state, owner).run()
