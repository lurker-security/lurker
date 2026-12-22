"""Inspect and authenticate the installed OpenBSD CLI's original RAID1C fixture."""

import hashlib
import os
from pathlib import Path
import secrets
import tempfile
from lurker_lab.common.scratch import scratch_root

from lurker_lab.common.records import atomic_bytes, json_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_vault_workload import verify_bsd_vault_access, verify_bsd_vault_namespace, verify_bsd_vault_payload
from lurker_lab.suites.bsd.bsd_veracrypt_evidence import native_session_listing, owned_native_session
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from .openbsd_crypto_chain import synchronous_ffs
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS, require_openbsd_exchange_tools
from lurker_lab.common.openbsd_guard import administrator_python, root_path
from .openbsd_mount import administrator_mount_source, create_openbsd_reboot_mountpoint
from .openbsd_raid1c_observer import administrator_raid1c_observer_source
from .openbsd_raid1c_recipe import (MIRROR_DUPLICATES, STORAGE_PHASES, SURVIVOR_SLOTS, openbsd_raid1c_busy_recipe,
                                     openbsd_raid1c_duplicate_recipe, openbsd_raid1c_input_refusal_recipe,
                                     openbsd_raid1c_lifecycle_recipe, openbsd_raid1c_metadata_recipe,
                                     openbsd_raid1c_passphrase_recipe, openbsd_raid1c_reboot_recipe,
                                     openbsd_raid1c_storage_recipe, openbsd_raid1c_survivor_recipe)
from .openbsd_softraid_profile import read_softraid_file_profile
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, grant_directories
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_source_digest import storage_fixture_image_hash


PAYLOAD = b'Lurker OpenBSD RAID1C refusal proof.\n'


class OpenBSDRaid1c:
    def __init__(self, case, inputs, identity, package, owner, archive=None, *, after_reboot=False):
        recipes = {'O01': openbsd_raid1c_lifecycle_recipe, 'O03': openbsd_raid1c_input_refusal_recipe,
                   'V04': openbsd_raid1c_passphrase_recipe, 'V05': openbsd_raid1c_duplicate_recipe,
                   'V06': openbsd_raid1c_busy_recipe, 'V09': openbsd_raid1c_metadata_recipe,
                   'V10': openbsd_raid1c_reboot_recipe}
        identifier = case.recipe['id']
        if identifier == 'V01':
            expected = openbsd_raid1c_storage_recipe(case.recipe['parameters']['filesystem'])
        elif identifier == 'O02':
            expected = openbsd_raid1c_survivor_recipe(case.recipe['parameters']['survivor'])
        else:
            expected = recipes[identifier]()
        if (case.recipe != expected or case.planned['key'] != expected['key']
                or case.retained or case.status != 'PASS' or identity.host_id != 'openbsd' or identity.system != 'OpenBSD'
                or not 0 < os.getuid() == os.geteuid() == identity.uid
                or identity.sudo != '/usr/local/bin/sudo' or not isinstance(owner, dict) or owner.get('uid') != identity.uid
                or owner.get('host_id') != 'openbsd' or owner.get('machine') != identity.machine
                or not owner.get('boot') or (identifier != 'V10' and owner['boot'] != identity.boot)
                or (after_reboot and (identifier != 'V10' or owner['boot'] == identity.boot))):
            raise ValueError('RAID1C metadata requires its assigned recipe and host owner')
        self.case, self.inputs, self.identity, self.package, self.owner = case, inputs, identity, package, owner
        self.archive = archive
        self.after_reboot = after_reboot
        # A preceding V10 in this round may already have changed the boot under the original lock.
        self.confirmed_handoff = owner['boot'] != identity.boot
        self.filesystem = expected['parameters'].get('filesystem', 'ufs2')
        if self.filesystem in OPENBSD_EXCHANGE_TOOLS:
            require_openbsd_exchange_tools(case, self.filesystem)
        self.binary = installed_candidate(case, package, after_reboot=after_reboot)
        try:
            self.sudo = [str(root_path(identity.sudo, single=True)), '-n', '--']
            self.python = administrator_python()
        except (OSError, ValueError):
            if after_reboot:
                case.check('original-reboot-resources-released', False)
            case.block('setup', {'capability': 'protected-os-python', 'problem': 'native-storage-authority-unavailable'})
        self.environment = private_environment(case, inputs, after_reboot=after_reboot)
        self.sources = case.work / 'payload' / 'mirror'
        self.image, self.peer, self.descriptor = (self.sources / name for name in ('image', 'peer', 'image.raid1c.json'))
        self.close_dispatched = False
        self.members = None
        self.survivor_slot = None
        self.held = None

    def native(self, label, argv, *, cleanup=False, control_input=None):
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        result = operation(label, argv, self.case.work, self.environment, timeout_seconds=60, control_input=control_input)
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise ValueError('Original RAID1C native observation did not complete')
        return bounded_regular_file(result['log'], 1024**2)

    def sessions(self, label, *, cleanup=False):
        return native_session_listing(self.native(label, [self.binary, 'session', '--json', '--color=never'], cleanup=cleanup))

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
        members = self.members if self.survivor_slot is None else {self.survivor_slot: self.members[self.survivor_slot]}
        source = self.image if self.survivor_slot is None else members[self.survivor_slot]['path']
        if not owned_native_session(self.original_sessions, self.sessions(label + '-sessions', cleanup=cleanup),
                                    source, str(self.target)):
            raise ValueError('Installed RAID1C session differs from the original fixture')
        program = administrator_raid1c_observer_source(self.filesystem, allow_confirmed_reboot=self.confirmed_handoff)
        argv = [*self.sudo, self.python, '-I', '-S', '-B', '-c', program]
        request = {'schema': 1, 'lock': self.owner, 'path': str(self.target), 'members': members}
        snapshot = self.native(label, argv, cleanup=cleanup, control_input=json_bytes(request))
        return load_json(snapshot)

    def close_argv(self):
        return [*self.sudo, self.binary, 'unmount', '--method', 'raid1c', str(self.target)]

    def mount_command(self, *, primary=None, peer=None, target=None):
        return ['mount', '--method', 'raid1c', '--member', str(peer or self.peer),
                str(primary or self.image), str(target or self.target)]

    def create(self, password, *, filesystem=None):
        case = self.case
        grant_directories(case, 'payload')
        self.sources.mkdir(mode=0o700)
        arguments = ['--filesystem', filesystem] if filesystem is not None else []
        self.terminal('create', ['create', '--method', 'raid1c', *arguments, '--member', str(self.peer), str(self.image), '--size=512MiB'],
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
        self.identify_members(original_profiles)
        case.check('created-native-resources-released', self.released('created'))
        case.add_evidence('raid1c-create-profiles', original_profiles)
        expected = case.recipe['parameters']['native_profile']
        case.check('native-profiles-match', all(all(item[field] == value for field, value in expected.items())
                                               for item in original_profiles.values())
                   and len({item['kdf_rounds'] for item in original_profiles.values()}) == 1)
        return original_profiles

    def identify_members(self, profiles):
        self.members = {str(item['member_index']): {'path': str(self.sources / name), 'source': self.original[name]}
                        for name, item in profiles.items()}

    def close(self, label, assertion, released, *, by_source=False):
        self.close_dispatched = True
        argv = [*self.sudo, self.binary, 'close', '--method', 'raid1c', str(self.image)] if by_source else self.close_argv()
        self.case.command(assertion, argv, self.case.work, self.environment)
        self.case.check(released, self.released(label))

    def payload(self, snapshot, *, write):
        directory = open_mount_directory(str(self.target))
        try:
            root = mount_root_metadata(os.fstat(directory))
            if root != snapshot['mount']['root']:
                raise ValueError('RAID1C payload requires the original held FFSv2 root')
            flags = (os.O_CREAT | os.O_EXCL | os.O_WRONLY if write else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK
            descriptor = os.open('proof.bin', flags, 0o600, dir_fd=directory)
            with os.fdopen(descriptor, 'wb' if write else 'rb') as stream:
                identity = storage_source_record(os.fstat(stream.fileno()))
                if ((identity['device'], identity['uid'], identity['mode'], identity['links']) !=
                        (root['device'], self.identity.uid, 0o100600, 1)):
                    raise ValueError('RAID1C payload differs from the original private regular file')
                if write:
                    stream.write(PAYLOAD)
                    stream.flush()
                    os.fsync(stream.fileno())
                    return hashlib.sha256(PAYLOAD).hexdigest()
                return hashlib.sha256(stream.read(len(PAYLOAD) + 1)).hexdigest()
        finally:
            os.close(directory)

    def hashes(self):
        members = {}
        for name, record in self.original.items():
            parent = self.held.parent if self.held is not None and name == self.held.name else self.sources
            folder = open_mount_directory(str(parent))
            try:
                members[name] = storage_fixture_image_hash(folder, record, name=name)
            finally:
                os.close(folder)
        descriptor = bounded_regular_file(self.descriptor, 4096)
        if self.private_record(self.descriptor, image=False) != self.descriptor_record or descriptor != self.descriptor_bytes:
            raise ValueError('RAID1C descriptor changed during credential refusal')
        return members | {'descriptor': hashlib.sha256(descriptor).hexdigest()}

    def wrong_passphrase(self, password):
        case = self.case
        initial = self.hashes()
        wrong = (b'X' if password[:1] != b'X' else b'Y') + password[1:]
        result = case.private_terminal_operation('wrong-passphrase', [*self.sudo, self.binary, *self.mount_command()],
                                                 case.work, self.environment, self.inputs, ['Passphrase: '], [wrong],
                                                 timeout_seconds=300)
        terminal_check(case, 'wrong-passphrase-terminal-protocol', result)
        case.check('wrong-passphrase-refused', result['exit'] == 1 and result['diagnostics'].get('authentication') is True)
        case.check('wrong-passphrase-native-state-preserved', self.released('wrong-passphrase'))
        final = self.hashes()
        case.add_evidence('raid1c-refusal-original-files', {'before': initial, 'after': final})
        case.check('wrong-passphrase-members-preserved', initial == final)

    def busy_close(self, snapshot, payload_digest):
        case = self.case
        original = open_mount_directory(os.getcwd())
        try:
            mounted = open_mount_directory(str(self.target))
            try:
                os.fchdir(mounted)
                try:
                    root = mount_root_metadata(os.fstat(mounted))
                    held = (os.getcwd() == str(self.target) and mount_root_metadata(os.stat('.')) == root
                            and root == snapshot['mount']['root'] and self.observe_open('busy-before') == snapshot)
                    case.add_evidence('raid1c-busy-consumer', {'pid': os.getpid(), 'root': root, 'held': held})
                    case.check('busy-consumer-admitted', held)
                    result = case.private_operation('busy-close', self.close_argv(), case.work, self.environment,
                                                    self.inputs, timeout_seconds=90)
                    terminal_check(case, 'busy-close-terminal-protocol', result)
                    case.check('busy-close-refused', result['exit'] == 1 and any(result['diagnostics'].values()))
                    case.check('busy-original-mount-and-members', self.observe_open('busy-after') == snapshot
                               and mount_root_metadata(os.stat('.')) == root)
                    case.check('busy-payload-unchanged', self.payload(snapshot, write=False) == payload_digest)
                finally:
                    os.fchdir(original)
            finally:
                os.close(mounted)
            released = mount_root_metadata(os.stat('.')) == mount_root_metadata(os.fstat(original))
        finally:
            os.close(original)
        case.check('busy-consumer-released', released)

    def duplicate(self, snapshot, payload_digest):
        case = self.case
        primary, peer = (self.sources / name for name in ('primary-alias', 'peer-alias'))
        target = self.target.with_name('duplicate')
        target.mkdir(mode=0o700)
        underlay = mount_root_metadata(target.lstat())
        original_members = self.members
        aliases = {}
        retired = False
        try:
            for original, alias in ((self.image, primary), (self.peer, peer)):
                os.link(original, alias, follow_symlinks=False)
                aliases[alias] = self.original[original.name] | {'links': 2}
                self.members = {index: value | {'source': value['source'] | {'links': 2}}
                                if value['path'] == str(original) else value for index, value in self.members.items()}
            def aliases_match():
                return all(storage_source_record(path.lstat()) == state for path, state in aliases.items())

            current = self.observe_open('duplicate-original-mirror')
            case.check('duplicate-fixture-ready', aliases_match() and current == snapshot and not os.path.ismount(target))
            pairs = ((self.image, self.peer), (primary, self.peer), (self.image, peer))
            for label, (source, member) in zip(MIRROR_DUPLICATES, pairs, strict=True):
                command = self.mount_command(primary=source, peer=member, target=target)
                result = case.private_operation(label, [*self.sudo, self.binary, *command], case.work,
                                                self.environment, self.inputs, timeout_seconds=90)
                terminal_check(case, label + '-terminal-protocol', result)
                case.check(label + '-refused', result['exit'] == 1 and result['diagnostics'].get('native-session-held') is True)
                case.check(label + '-source-stable', aliases_match() and self.observe_open(label + '-after') == snapshot
                           and not os.path.ismount(target) and self.payload(snapshot, write=False) == payload_digest)
        finally:
            if (not case.retained and not os.path.ismount(target) and mount_root_metadata(target.lstat()) == underlay
                    and self.observe_open('duplicate-retire-check', cleanup=True) == snapshot
                    and all(storage_source_record(path.lstat()) == state for path, state in aliases.items())):
                for path in aliases:
                    path.unlink()
                self.members = original_members
                target.rmdir()
                retired = all(self.private_record(self.sources / name, image=True) == record
                              for name, record in self.original.items())
        case.check('duplicate-leaves-retired', retired)

    def session_status_matches(self, snapshot):
        """Check both CLI selectors against the native mirror mount."""
        def status(label, path):
            argv = [self.binary, 'session', 'status', str(path), '--json', '--color=never']
            return load_json(self.native(label, argv))

        source = status('status-source', self.image)
        mount = status('status-mount', self.target)
        expected = {'kind': 'Vault', 'method': 'raid1c', 'backend': 'raid1c', 'state': 'Mounted',
                    'source_path': str(self.image), 'mountpoint': str(self.target),
                    'mapper_path': snapshot['mount']['source'], 'filesystem_type': 'ffs',
                    'privilege_mode': 'privileged', 'effective_mode': 'privileged',
                    'suspended': False, 'readonly': False}
        return (isinstance(source, dict) and json_bytes(source) == json_bytes(mount)
                and json_bytes({name: source.get(name) for name in expected}) == json_bytes(expected))

    def verify_reopen(self, password, original_fs, payload_digest):
        case = self.case
        self.close_dispatched = False
        self.terminal('reopen', self.mount_command(), ['Passphrase: '], password)
        snapshot = self.observe_open('reopen-native-raid1c')
        case.add_evidence('raid1c-reopened-native-volume', snapshot)
        case.check('reopened-original-ffs2-and-members',
                   snapshot['filesystem'] == original_fs and set(snapshot['array']['vnodes']) == {'0', '1'})
        case.check('reopened-payload-match', self.payload(snapshot, write=False) == payload_digest)
        lifecycle = case.recipe['id'] == 'O01'
        if lifecycle:
            case.check('session-status-matches', self.session_status_matches(snapshot))
        self.close('reopened-and-closed', 'reopen-close-exit', 'reopen-resources-released', by_source=lifecycle)

    def read_mount_as_administrator(self, path):
        if path != self.mountpoint:
            raise ValueError('RAID1C statfs requires the original mountpoint')
        self.mount_observations += 1
        program = administrator_mount_source(allow_confirmed_reboot=self.confirmed_handoff)
        argv = [*self.sudo, self.python, '-I', '-S', '-B', '-c', program]
        prefix = 'reboot-' if self.after_reboot else ''
        request = {'schema': 1, 'lock': self.owner, 'path': path}
        return load_json(self.native(f'{prefix}raid1c-mount-statfs-{self.mount_observations}', argv,
                                     control_input=json_bytes(request)))

    def prepare_storage_mount_observation(self):
        _, self.probe = case_mount_probe(self.case, self.inputs.tools['cc'], self.environment,
                                         after_reboot=self.after_reboot)
        self.mountpoint, self.point = str(self.target), self.target
        self.admin = self.python
        self.mount_observations = 0
        self.probe.openbsd_authority = self.read_mount_as_administrator

    def open_storage_phase(self, phase, password, original_fs):
        self.close_dispatched = False
        command = (self.mount_command() if phase == 'write'
                   else ['mount', str(self.image), self.mountpoint])
        self.terminal(phase, command, ['Passphrase: '], password)
        snapshot = self.observe_open(phase + '-native-raid1c')
        mount = self.probe.read_mount(self.mountpoint)
        facts = snapshot['filesystem']
        root = mount['root']
        self.case.add_evidence(phase + '-raid1c-native-volume', snapshot | {'descriptor_mount': mount})
        self.case.check(phase + '-original-filesystem-and-members', facts['filesystem'] == self.filesystem
                        and (self.filesystem in OPENBSD_EXCHANGE_TOOLS or synchronous_ffs(snapshot['mount'].get('flags')))
                        and original_fs in (None, facts) and set(snapshot['array']['vnodes']) == {'0', '1'}
                        and mount['mount_id'] == 'fsid:' + snapshot['mount']['fsid']
                        and all(mount[field] == snapshot['mount'][field]
                                for field in ('root', 'source', 'filesystem', 'mountpoint', 'readonly'))
                        and not mount['readonly'] and (root['uid'], root['gid'], root['mode'])
                        == (self.identity.uid, os.getgid(), 0o40700))
        return snapshot, mount

    def storage_mount_unchanged(self, phase, snapshot, mount):
        return (self.observe_open(phase) == snapshot and self.probe.read_mount(self.mountpoint) == mount)

    def close_storage_phase(self, phase, snapshot, mount):
        self.case.check(phase + '-volume-before-close',
                        self.storage_mount_unchanged(phase + '-before-close', snapshot, mount))
        self.close(phase + '-closed', phase + '-close-exit', phase + '-resources-released')

    def verify_storage_source(self, profiles):
        observed = self.profiles()
        self.case.add_evidence('raid1c-final-profiles', observed)
        self.case.check('native-profiles-stable', observed == profiles)
        installed = installed_package_unchanged(self.package)
        self.case.add_evidence('installed-source-final', installed)
        self.case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])

    def exercise_storage(self, password):
        payloads = load_payload_inputs(str(prepare_storage_case_inputs(self.case, self.archive)))
        self.prepare_storage_mount_observation()
        profiles = self.create(password, filesystem=self.filesystem)
        original_fs = None
        for phase in STORAGE_PHASES:
            snapshot, mount = self.open_storage_phase(phase, password, original_fs)
            original_fs = snapshot['filesystem']
            verify_bsd_vault_payload(self, phase, mount, payloads)
            if phase == 'write':
                verify_bsd_vault_namespace(self, mount, payloads, 'raid1c-namespace', inner_filesystem=self.filesystem)
            if phase == 'verify':
                modes = (0o100600, 0o100700) if self.filesystem in OPENBSD_EXCHANGE_TOOLS else (0o100600,)
                verify_bsd_vault_access(self, mount, payloads, file_modes=modes)
            self.close_storage_phase(phase, snapshot, mount)
        self.verify_storage_source(profiles)

    def restore_held_member(self):
        held = self.held
        missing = self.sources / held.name
        record = self.original[missing.name]
        if os.path.lexists(missing) or self.private_record(held, image=True) != record:
            raise ValueError('The closed RAID1C member cannot return to its original path')
        held.rename(missing)
        self.held = None
        held.parent.rmdir()
        return self.private_record(missing, image=True) == record

    def verify_survivor(self, password, original_fs, payload_digest):
        case = self.case
        slot = SURVIVOR_SLOTS[case.recipe['parameters']['survivor']]
        active = Path(self.members[slot]['path'])
        missing = self.peer if active == self.image else self.image
        hold_dir = self.sources / 'held'
        hold_dir.mkdir(mode=0o700)
        held = hold_dir / missing.name
        missing.rename(held)
        self.held = held
        initial = self.hashes()
        case.check('only-assigned-member-present', not os.path.lexists(missing)
                   and self.private_record(active, image=True) == self.original[active.name])
        ordinary = ['mount', str(self.image), str(self.target)]
        result = case.private_operation('ordinary-open', [*self.sudo, self.binary, *ordinary], case.work,
                                        self.environment, self.inputs, timeout_seconds=90)
        terminal_check(case, 'ordinary-open-terminal-protocol', result)
        matches = result['diagnostics']
        case.check('ordinary-open-refused', result['exit'] == 1 and matches.get('missing-member') is True
                   and (slot == '1' or matches.get('missing-file') is True))
        case.check('ordinary-open-state-preserved', self.released('ordinary-refused') and initial == self.hashes()
                   and not os.path.lexists(missing))
        self.survivor_slot = slot
        self.close_dispatched = False
        command = ['mount', '--method', 'raid1c', '--degraded', str(active), str(self.target)]
        self.terminal('degraded-open', command, ['Passphrase: '], password)
        snapshot = self.observe_open('degraded-native-raid1c')
        case.add_evidence('raid1c-degraded-native-volume', snapshot | {'original_survivor_slot': slot})
        case.check('degraded-original-filesystem-and-survivor', snapshot['filesystem'] == original_fs
                   and snapshot['array'].get('degraded') is True and set(snapshot['array']['vnodes']) == {slot})
        case.check('degraded-payload-match', self.payload(snapshot, write=False) == payload_digest)
        self.close('degraded-closed', 'degraded-close-exit', 'degraded-resources-released')
        case.check('held-member-restored', self.restore_held_member())

    def refuse_member_and_keyfile(self):
        case = self.case
        initial = self.hashes()
        root = self.sources.parent
        keyfile, rejected = root / 'regular-keyfile', root / 'rejected-crypto'
        contents = bytes(range(32))
        atomic_bytes(keyfile, contents)
        key_identity = self.private_record(keyfile, image=False)
        commands = {
            'duplicate-member': self.mount_command(peer=self.image),
            'crypto-keyfile': ['create', '--method', 'softraid', '--key-file', str(keyfile), str(rejected), '--size=512MiB'],
        }
        for label, argv in commands.items():
            result = case.private_operation(label, [*self.sudo, self.binary, *argv], case.work,
                                            self.environment, self.inputs, timeout_seconds=120)
            terminal_check(case, label + '-terminal-protocol', result)
            expected = case.recipe['parameters']['private_diagnostics'][label]
            case.check(label + '-refused', type(result['exit']) is int and result['exit'] == 1
                       and all(result['diagnostics'].get(name) is True for name in expected))
            case.check(label + '-native-state-preserved', self.released(label + '-released'))
            after = self.hashes()
            case.add_evidence(label + '-original-files', {'before': initial, 'after': after})
            case.check(label + '-members-preserved', initial == after)
        case.check('crypto-keyfile-and-destination-preserved', self.private_record(keyfile, image=False) == key_identity
                   and bounded_regular_file(keyfile, len(contents)) == contents and not os.path.lexists(rejected))

    def exercise(self):
        case = self.case
        password = secrets.token_urlsafe(32).encode('ascii')
        identifier = case.recipe['id']
        if identifier == 'V01':
            self.exercise_storage(password)
            return
        original_profiles = self.create(password)
        if identifier == 'O03':
            self.refuse_member_and_keyfile()
            return
        self.terminal('open', self.mount_command(), ['Passphrase: '], password)
        snapshot = self.observe_open('open-native-raid1c')
        case.add_evidence('raid1c-native-volume', snapshot)
        case.check('original-ffs2-and-both-members-authenticated',
                   snapshot['filesystem']['filesystem'] == 'ufs2' and set(snapshot['array']['vnodes']) == {'0', '1'})
        if identifier != 'V09':
            digest = hashlib.sha256(PAYLOAD).hexdigest()
            case.check('written-payload-match', self.payload(snapshot, write=True) == digest)
        if identifier == 'V05':
            self.duplicate(snapshot, digest)
        if identifier == 'V06':
            self.busy_close(snapshot, digest)
        self.close('closed', 'close-exit', 'native-resources-released')
        if identifier == 'O02':
            self.verify_survivor(password, snapshot['filesystem'], digest)
            return
        if identifier == 'V04':
            self.wrong_passphrase(password)
        if identifier != 'V09':
            self.verify_reopen(password, snapshot['filesystem'], digest)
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
        if self.held is not None and not self.restore_held_member():
            return False
        self.target.rmdir()
        self.target.parent.rmdir()
        names = ('payload', 'home', 'tmp')
        if self.after_reboot:
            names += ('reboot-home', 'reboot-tmp')
        return cleanup_private_trees(self.case, names)['clean']

    def record_cleanup(self):
        case = self.case
        try:
            clean = self.cleanup()
        except (OSError, ValueError, KeyError, TypeError) as error:
            clean = False
            case.add_evidence('raid1c-cleanup-error', {'error_type': type(error).__name__})
        case.cleanup = 'clean' if clean else 'retained'
        if not clean and not case.retained:
            case.retained.append({'kind': 'openbsd-raid1c-fixture', 'operation': str(self.sources), 'reason': 'protocol'})
        return clean

    def record_baseline(self):
        case = self.case
        _, self.baseline = capture_storage(case, self.inputs, self.identity, self.environment, 'storage-before')
        if self.baseline.get('valid') is not True and not case.retained:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', self.baseline.get('valid') is True)
        self.original_sessions = self.sessions('sessions-before')
        case.check('session-baseline-readable', True)

    def prepare_mountpoint(self):
        if self.case.recipe['id'] == 'V10':
            self.target = create_openbsd_reboot_mountpoint(self.identity.uid)
        else:
            parent = Path(tempfile.mkdtemp(prefix='lurker-' + self.case.recipe['id'].lower() + '-',
                                           dir=scratch_root()))
            self.target = parent / 'mnt'
            self.target.mkdir(mode=0o700)
        self.underlay = mount_root_metadata(self.target.lstat())
        self.case.cleanup = 'unknown'

    def run(self):
        case = self.case
        self.record_baseline()
        self.prepare_mountpoint()
        try:
            self.exercise()
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('raid1c-observation-error', {'error_type': type(error).__name__, 'problem': str(error)})
            case.check(case.recipe['assertions'][len(case.steps)]['id'], None)
        finally:
            clean = self.record_cleanup()
        case.check('cleanup-complete', clean)


def openbsd_raid1c_case(case, inputs, identity, package, owner, archive=None):
    OpenBSDRaid1c(case, inputs, identity, package, owner, archive).run()
