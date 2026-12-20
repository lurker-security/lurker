"""Exercise installed storage refusals only on private Mac files and images."""

from lurker_lab.suites.storage.storage_commands import cli_size
import hashlib
import os
from pathlib import Path

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.directories.directory_preferences import case_sessions
from lurker_lab.suites.file_crypto.file_objects import object_snapshot, same_protected_object
from lurker_lab.suites.packages.installed import installed_under_lock
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .macos_directory_storage import MacDirectoryImage
from .macos_guardian_evidence import registry_sessions
from .macos_image_case import MacImageLifecycle, image_identity
from .macos_refusal_checks import DATA, busy_close, duplicate_clear, duplicate_opens, payload_digest, wrong_passphrase
from .macos_keyfile_case import MacVeraCryptKeyfile
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


SENTINEL = b'Lurker protected destination\n'


def destination_snapshot(path, directory):
    marker = path / 'sentinel' if directory else path
    records = {'file': object_snapshot(marker)}
    if directory:
        records['directory'] = object_snapshot(path)
    return records


def protect_destination(lifecycle, passphrase):
    case, source = lifecycle.case, lifecycle.source
    directory = lifecycle.backend in DIRECTORY_ENGINES
    if directory:
        source.mkdir(mode=0o700)
    marker = source / 'sentinel' if directory else source
    with marker.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(SENTINEL)
        stream.flush()
        os.fsync(stream.fileno())
    before = destination_snapshot(source, directory)
    case.add_evidence('protected-destination', before)
    case.check('fixture-ready', before['file'].get('sha256') == hashlib.sha256(SENTINEL).hexdigest()
               and before['file']['links'] == 1 and before['file']['mode'] == 0o100600
               and all(item.get('uid') == os.getuid() and item['valid'] for item in before.values())
               and (not directory or before['directory']['mode'] == 0o40700 and before['directory']['entries'] == 1))
    operands = [str(source)] if directory else [str(source), cli_size(case.recipe['parameters']['size_gb'])]
    prompts = ['Passphrase: ', 'Confirm passphrase: '] if lifecycle.backend == 'apfs' else []
    result = case.private_terminal_operation('refuse', [lifecycle.binary, 'create', '--method', lifecycle.backend, *operands],
                                             case.work, lifecycle.environment, lifecycle.inputs, prompts,
                                             [passphrase] * len(prompts), timeout_seconds=120)
    terminal_check(case, 'refuse-terminal-protocol', result)
    case.check('refuse-exit', result['exit'])
    case.check('refuse-diagnostic', result['diagnostics'].get('existing-destination') is True)
    after = destination_snapshot(source, directory)
    case.add_evidence('destination-after-create', after)
    case.check('destination-unchanged', all(same_protected_object(record, after[key]) for key, record in before.items()))
    case.check('no-active-create-session', lifecycle.closed_fixture('refused-create'))


class StorageRefusals:
    duplicate = None

    def cleanup(self):
        if self.duplicate is not None:
            try:
                if not duplicate_clear(self) or os.path.lexists(self.duplicate[2]):
                    return {'clean': False, 'problem': 'duplicate fixture ownership unresolved'}
            except (OSError, ValueError):
                return {'clean': False, 'problem': 'duplicate fixture identity unavailable'}
        return super().cleanup()

    def resources(self, label):
        table = self.native(label + '-mounts', ['/sbin/mount']).decode('utf-8')
        if not table.strip():
            raise ValueError('Mac mount inventory is unavailable')
        return self.inventory(label + '-disks'), sorted(table.splitlines()), registry_sessions()

    def closed_fixture(self, label):
        if self.backend in DIRECTORY_ENGINES:
            if not self.plaintext_closed(label) or case_sessions(self.source, self.mountpoint):
                return False
        elif not self.detached(label):
            return False
        return self.resources(label + '-resources') == self.original

    def exercise_vault(self, passphrase):
        case = self.case
        uuid = None
        if self.backend in DIRECTORY_ENGINES:
            self.create_directory(passphrase)
        elif self.backend == 'veracrypt':
            self.terminal('create', 'create', ['--filesystem', 'exfat', str(self.source), '--size=512MiB'], passphrase)
            self.source_identity = image_identity(self.source, os.getuid())
            case.check('private-vault-created', self.source.stat().st_size == 512 * 1024**2)
        else:
            uuid = self.create_image(passphrase)
        case.check('create-left-no-attachment', self.closed_fixture('vault-created'))
        for phase in ('open', 'reopen'):
            self.terminal(phase, 'mount', [str(self.source), self.mountpoint], passphrase)
            self.volume = self.observe(phase + '-mounted')
            if self.backend not in DIRECTORY_ENGINES:
                uuid = uuid or self.volume['uuid']
            case.add_evidence(phase + '-native-volume', self.volume)
            case.check(phase + '-mount-identified', self.volume.get('uuid') == uuid)
            digest = payload_digest(self, phase, write=phase == 'open')
            case.check(phase + '-payload-match', digest == hashlib.sha256(DATA).hexdigest())
            if phase == 'open' and case.recipe['id'] == 'V05':
                duplicate_opens(self, passphrase)
            elif phase == 'open' and case.recipe['id'] == 'V06':
                busy_close(self)
            self.close(phase + '-close', phase + '-volume-before-close')
            case.check(phase + '-released', self.closed_fixture(phase + '-closed'))
            self.volume = None
            if phase == 'open' and case.recipe['id'] == 'V04':
                wrong_passphrase(self, passphrase)

    def exercise(self, passphrase):
        case = self.case
        directory = self.backend in DIRECTORY_ENGINES
        if directory:
            self.prepare_backing()
        else:
            Path(self.mountpoint).mkdir(mode=0o700)
            if self.backend == 'veracrypt':
                self.baseline = self.listing('initial-engine')
        self.original = self.resources('refusal-before')
        if not self.closed_fixture('admit-refusal'):
            raise ValueError('Mac fixture has a pre-existing native attachment or session')
        if case.recipe['id'] == 'V07':
            protect_destination(self, passphrase)
        else:
            self.exercise_vault(passphrase)
        if directory:
            case.check('apfs-backing-retired', self.retire('refusal-retire'))
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
        case.check('native-negative-procedure-completed', self.detached('refusal-complete'))


class MacFileRefusal(StorageRefusals, MacImageLifecycle):
    pass


class MacVeraCryptRefusal(StorageRefusals, MacVeraCryptKeyfile):
    include_volume_uuid = True


class MacDirectoryRefusal(StorageRefusals, MacDirectoryImage):
    pass


def macos_storage_refusal(case, inputs, identity, state, owner):
    if (not installed_under_lock(state, owner) or any(owner.get(key) != getattr(identity, key)
                                                     for key in ('host_id', 'uid', 'machine', 'boot'))):
        raise ValueError('Mac storage refusal requires the installed package under the original lock')
    backend = case.recipe['parameters']['backend']
    if backend in DIRECTORY_ENGINES:
        lifecycle = MacDirectoryRefusal(case, inputs, identity, state)
    elif backend == 'veracrypt':
        lifecycle = MacVeraCryptRefusal(case, inputs, state)
    else:
        lifecycle = MacFileRefusal(case, inputs, state, backend)
    lifecycle.package = state
    lifecycle.run()
