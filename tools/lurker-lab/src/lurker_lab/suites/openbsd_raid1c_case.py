"""Inspect the installed OpenBSD CLI's original two-member RAID1C fixture."""

import os
from pathlib import Path
import secrets
import tempfile

from lurker_lab.common.records import json_bytes
from .age_passphrase import terminal_check
from .bsd_reader_admin import bounded_regular_file
from .bsd_veracrypt_evidence import native_session_listing, owned_native_session
from .bundles import load_json
from .installed import installed_candidate, private_environment
from .installed_helper import installed_package_unchanged
from .linux_loop_identity import storage_source_record
from .mount_paths import mount_root_metadata, open_mount_directory
from .openbsd_guard import administrator_python, root_path
from .openbsd_raid1c_observer import administrator_raid1c_observer_source
from .openbsd_raid1c_recipe import openbsd_raid1c_metadata_recipe
from .openbsd_softraid_profile import read_softraid_file_profile
from .private_cleanup import cleanup_private_trees
from .storage_inventory import capture_storage


class Raid1cMetadata:
    def __init__(self, case, inputs, identity, package, owner):
        if (case.recipe != openbsd_raid1c_metadata_recipe() or case.planned['key'] != case.recipe['key']
                or case.retained or case.status != 'PASS' or identity.host_id != 'openbsd' or identity.system != 'OpenBSD'
                or not 0 < os.getuid() == os.geteuid() == identity.uid
                or identity.sudo != '/usr/local/bin/sudo' or not isinstance(owner, dict) or owner.get('uid') != identity.uid
                or owner.get('host_id') != 'openbsd' or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
            raise ValueError('RAID1C metadata requires its assigned recipe and host owner')
        self.case, self.inputs, self.identity, self.package, self.owner = case, inputs, identity, package, owner
        self.binary = installed_candidate(case, package)
        try:
            self.sudo = [str(root_path(identity.sudo, single=True)), '-n', '--']
            self.python = administrator_python()
        except (OSError, ValueError):
            case.block('setup', {'capability': 'protected-os-python', 'problem': 'native-storage-authority-unavailable'})
        self.environment = private_environment(case, inputs)
        self.sources = case.work / 'payload' / 'mirror'
        self.image, self.peer, self.descriptor = (self.sources / name for name in ('image', 'peer', 'image.raid1c.json'))
        self.close_dispatched = False
        self.members = None

    def native(self, label, argv, *, cleanup=False, control_input=None):
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        result = operation(label, argv, self.case.work, self.environment, timeout_seconds=60, control_input=control_input)
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise ValueError('Original RAID1C native observation did not complete')
        return bounded_regular_file(result['log'], 1024**2)

    def sessions(self, label, *, cleanup=False):
        return native_session_listing(self.native(label, [*self.sudo, self.binary, 'list', '--color=never'], cleanup=cleanup))

    def released(self, label, *, cleanup=False):
        _, inventory = capture_storage(self.case, self.inputs, self.identity, self.environment, label + '-inventory',
                                       cleanup=cleanup)
        return inventory == self.baseline and self.sessions(label + '-sessions', cleanup=cleanup) == self.original_sessions

    def terminal(self, label, command, prompts, secret):
        result = self.case.private_terminal_operation(label, [*self.sudo, self.binary, *command], self.case.work,
                                                      self.environment, self.inputs, prompts, [secret] * len(prompts),
                                                      timeout_seconds=300)
        terminal_check(self.case, label + '-terminal-protocol', result)
        self.case.check(label + '-exit', result['exit'])

    def private_record(self, path, *, image):
        source = storage_source_record(path.lstat())
        if ((source['uid'], source['gid'], source['mode'], source['links']) != (self.identity.uid, os.getgid(), 0o100600, 1)
                or (image and source['bytes'] != 536870912) or (not image and not 0 < source['bytes'] <= 4096)):
            raise ValueError('RAID1C source is outside its original owned private file profile')
        return source

    def profiles(self):
        if (self.private_record(self.descriptor, image=False) != self.descriptor_record
                or bounded_regular_file(self.descriptor, 4096) != self.descriptor_bytes):
            raise ValueError('RAID1C descriptor changed')
        folder = open_mount_directory(str(self.sources))
        try:
            records = {name: read_softraid_file_profile(folder, name, record, 'raid1c') for name, record in self.original.items()}
        finally:
            os.close(folder)
        return records

    def observe_open(self, label, *, cleanup=False):
        if not owned_native_session(self.original_sessions, self.sessions(label + '-sessions', cleanup=cleanup),
                                    self.image, str(self.target)):
            raise ValueError('Installed RAID1C session differs from the original fixture')
        argv = [*self.sudo, self.python, '-I', '-S', '-B', '-c', administrator_raid1c_observer_source()]
        request = {'schema': 1, 'lock': self.owner, 'path': str(self.target), 'members': self.members}
        snapshot = self.native(label, argv, cleanup=cleanup, control_input=json_bytes(request))
        return load_json(snapshot)

    def close_argv(self):
        return [*self.sudo, self.binary, 'unmount', '--type', 'raid1c', str(self.target)]

    def exercise(self):
        case = self.case
        self.sources.parent.mkdir(mode=0o700, exist_ok=True)
        self.sources.mkdir(mode=0o700)
        password = secrets.token_urlsafe(32).encode('ascii')
        self.terminal('create', ['create', '--type', 'raid1c', '--member', str(self.peer), str(self.image), '0.5'],
                      ['Passphrase: ', 'Confirm passphrase: '], password)
        self.original = {path.name: self.private_record(path, image=True) for path in (self.image, self.peer)}
        self.descriptor_record = self.private_record(self.descriptor, image=False)
        self.descriptor_bytes = bounded_regular_file(self.descriptor, 4096)
        metadata = load_json(self.descriptor_bytes)
        original_profiles = self.profiles()
        uuid = original_profiles['image']['volume_uuid']
        case.check('created-members-and-descriptor',
                   len({(item['device'], item['inode']) for item in self.original.values()}) == 2
                   and isinstance(metadata, dict) and type(metadata.get('version')) is int
                   and metadata == {'version': 1, 'volume_type': 'raid1c', 'array_uuid': uuid, 'member_paths': ['image', 'peer']}
                   and {item['volume_uuid'] for item in original_profiles.values()} == {uuid}
                   and {item['member_index'] for item in original_profiles.values()} == {0, 1})
        self.members = {str(item['member_index']): {'path': str(self.sources / name), 'source': self.original[name]}
                        for name, item in original_profiles.items()}
        case.check('created-native-resources-released', self.released('created'))
        case.add_evidence('raid1c-create-profiles', original_profiles)
        expected = case.recipe['parameters']['native_profile']
        case.check('native-profiles-match', all(all(item[field] == value for field, value in expected.items())
                                               for item in original_profiles.values())
                   and len({item['kdf_rounds'] for item in original_profiles.values()}) == 1)
        self.terminal('open', ['mount', '--type', 'raid1c', '--member', str(self.peer), str(self.image), str(self.target)],
                      ['Passphrase: '], password)
        snapshot = self.observe_open('open-native-raid1c')
        case.add_evidence('raid1c-native-volume', snapshot)
        case.check('original-ffs2-and-both-members-authenticated',
                   snapshot['filesystem']['filesystem'] == 'ufs2' and set(snapshot['array']['vnodes']) == {'0', '1'})
        self.close_dispatched = True
        case.command('close-exit', self.close_argv(), case.work, self.environment)
        case.check('native-resources-released', self.released('closed'))
        observed = self.profiles()
        case.add_evidence('raid1c-final-profiles', observed)
        case.check('native-profiles-stable', original_profiles == observed)

    def cleanup(self):
        if self.case.retained:
            return False
        if not self.released('final', cleanup=True):
            package = installed_package_unchanged(self.package)
            if self.close_dispatched or self.members is None or not package['bytes_match'] or not package['admin_owned']:
                return False
            self.observe_open('cleanup-owned', cleanup=True)
            self.close_dispatched = True
            self.native('cleanup-close', self.close_argv(), cleanup=True)
            if not self.released('cleanup-released', cleanup=True):
                return False
        if mount_root_metadata(self.target.lstat()) != self.underlay:
            return False
        self.target.rmdir()
        self.target.parent.rmdir()
        return cleanup_private_trees(self.case)['clean']

    def run(self):
        case = self.case
        _, self.baseline = capture_storage(case, self.inputs, self.identity, self.environment, 'storage-before')
        if self.baseline.get('valid') is not True and not case.retained:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', self.baseline.get('valid') is True)
        self.original_sessions = self.sessions('sessions-before')
        case.check('session-baseline-readable', True)
        parent = Path(tempfile.mkdtemp(prefix='lurker-v09-', dir=Path('/tmp').resolve(strict=True)))
        self.target = parent / 'mnt'
        self.target.mkdir(mode=0o700)
        self.underlay = mount_root_metadata(self.target.lstat())
        case.cleanup = 'unknown'
        try:
            self.exercise()
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('raid1c-observation-error', {'error_type': type(error).__name__, 'problem': str(error)})
            case.check(case.recipe['assertions'][len(case.steps)]['id'], None)
        finally:
            try:
                clean = self.cleanup()
            except (OSError, ValueError, KeyError, TypeError) as error:
                clean = False
                case.add_evidence('raid1c-cleanup-error', {'error_type': type(error).__name__})
            case.cleanup = 'clean' if clean else 'retained'
            if not clean and not case.retained:
                case.retained.append({'kind': 'openbsd-raid1c-fixture', 'operation': str(self.sources), 'reason': 'protocol'})
        case.check('cleanup-complete', clean)


def openbsd_raid1c_metadata_case(case, inputs, identity, package, owner):
    Raid1cMetadata(case, inputs, identity, package, owner).run()
