"""Run the R02 preferences lifecycle on the installed Mac directory engines."""

import os
from pathlib import Path
import platform
import stat
import sys

from lurker_lab.common.records import json_bytes, sha256_file
from . import directory_preferences
from .bundles import load_json
from .catalog import assertion, key_for
from .cryfs_profile import CRYFS_PROFILE_LINES, cryfs_profile_recipe, native_cryfs_profile
from .directory_credential_recipe import credential_entry_secret, directory_credential_recipe, macos_credential_refusal_recipe
from .directory_profile import directory_profile_recipe, read_directory_profile
from .macos_backing import exact_transport
from .macos_guardian_evidence import mount_record
from .macos_guard import trusted_path
from .macos_image_case import MacImageLifecycle, admit_image_case
from lurker_lab.common.mount_paths import mount_root_metadata
from .mount_probe import NativeMountProbe, case_mount_probe
from .mounted_identity import MountGuard
from .mounted_preferences import preferences_expected, run_preferences_phase
from .private_cleanup import cleanup_private_trees
from .qualification_scope import DIRECTORY_ENGINES


OPERATION = 'macos-preferences'
PHASES = ('first', 'second', 'verify')
CRYFS_BINARY = 'Contents/Helpers/cryfs'


def macos_preferences_recipe(backend):
    if backend not in DIRECTORY_ENGINES:
        raise ValueError('Mac R02 requires a default directory encryption engine')
    checks = [assertion('installed-artifact-match'), assertion('native-inventory-readable'),
              assertion('plain-apfs-backing'), assertion('create-terminal-protocol'), assertion('create-exit', 0),
              assertion('ciphertext-directory-owned')]
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified'), assertion(phase + '-preferences-match'),
                       assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-detached')))
    checks.append(assertion('cleanup-complete'))
    return {'schema': 1, 'key': f'macos/R02/{backend}/apfs/backing/file-backed-dir/login-user/cli/passphrase/none/default',
            'id': 'R02', 'host': 'macos', 'suite': 'regression', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 900, 'requires': [key_for('macos', 'B05')], 'fixture': 'private-files',
            'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend, 'filesystem': 'apfs', 'volume_encrypted': False}, 'assertions': checks}


def macos_directory_profile_recipe(backend):
    profile_recipe = cryfs_profile_recipe if backend == 'cryfs' else directory_profile_recipe
    return profile_recipe(macos_preferences_recipe(backend), cleanup_checks=1)


def macos_worker_loss_policy_recipe(backend):
    recipe = macos_preferences_recipe(backend)
    recipe.update(id='R03', key=recipe['key'].replace('/R02/', '/R03/').removesuffix('/default') + '/negative-policy-blocked',
                  requires=[], timeout_seconds=60, cleanup='policy-no-change',
                  assertions=[assertion('native-worker-loss-procedure-completed')])
    recipe['parameters']['negative_policy'] = 'physical-mac-happy-only'
    return recipe


def containing_mount(output):
    rows = output.splitlines()
    if len(rows) != 2 or not rows[0].endswith('Mounted on'):
        raise ValueError('the Mac APFS backing has no unambiguous native mount')
    fields = rows[1].split(maxsplit=5)
    if len(fields) != 6 or not fields[5].startswith('/'):
        raise ValueError('the Mac APFS backing mount path is unavailable')
    return fields[5]


def run_phase(request):
    required = {'schema', 'phase', 'mount', 'work', 'compiled'}
    if (platform.system() != 'Darwin' or os.getuid() != os.geteuid() or os.getuid() <= 0
            or not isinstance(request, dict) or set(request) != required or type(request['schema']) is not int
            or request['schema'] != 1 or request['phase'] not in PHASES):
        raise ValueError('Mac preferences require the assigned login and fixed phase request')
    mount, work = request['mount'], Path(request['work'])
    target = mount['mountpoint']
    if (not work.is_absolute() or work != work.resolve(strict=True) or target != str(work / 'payload/mount')
            or mount['system'] != 'Darwin' or mount['filesystem'] != 'fuse-t' or mount['readonly'] is not False):
        raise ValueError('Mac preferences require the exact writable FSKit mount in the case directory')
    probe = NativeMountProbe(request['compiled'])
    with MountGuard(target, mount, os.getuid(), probe=probe) as guard:
        records = run_preferences_phase(guard, request['phase'])
    return {'schema': 1, 'status': 'PASS', 'uid': os.getuid(), 'phase': request['phase'], 'mount': mount, 'records': records}


class MacPreferencesLifecycle(MacImageLifecycle):
    def __init__(self, case, inputs, identity, state, backend):
        super().__init__(case, inputs, state, backend)
        self.source = self.source.with_name('vault')
        self.identity = identity
        self.initial_mounts = None
        self.installed = state['installed']

    def mounts(self, label, *, cleanup=False):
        return self.native(label, ['/sbin/mount'], cleanup=cleanup).decode('utf-8')

    def backing_identity(self):
        info = self.source.parent.stat()
        return {'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid}

    def observe(self, label, *, cleanup=False):
        table = self.mounts(label + '-mount-table', cleanup=cleanup)
        cipher = self.source.lstat()
        observed = self.probe.read_mount(self.mountpoint)
        if (self.backing_identity() != self.backing or (cipher.st_dev, cipher.st_ino) != self.source_identity
                or not exact_transport(mount_record(table, self.mountpoint), 'fuse-t', 'local', 'fskit')
                or observed['filesystem'] != 'fuse-t' or observed['readonly'] is not False
                or observed['root']['device'] == self.backing['device']):
            raise ValueError('the Mac directory vault changed its original ciphertext or FSKit mount')
        self.case.add_evidence(label + '-identity', observed)
        return observed

    def closed(self, label, *, cleanup=False):
        table = self.mounts(label + '-mount-table', cleanup=cleanup)
        return (mount_record(table, self.mountpoint) is None and not os.path.ismount(self.mountpoint)
                and sorted(table.splitlines()) == self.initial_mounts and self.detached(label + '-disks', cleanup=cleanup))

    def restore_detached_fence(self):
        sessions = directory_preferences.case_sessions(self.source, self.mountpoint)
        if not sessions:
            return True
        session, = sessions
        point = Path(self.mountpoint)
        source, target = self.source.lstat(), point.lstat()
        uid = os.getuid()
        expected_fence = {'armed': True, 'owner': uid, 'original_mode': 0o700,
                          'identity': {'device': target.st_dev, 'inode': target.st_ino}}
        if (session.get('backend') != 'cryptomator' or session.get('source') != str(self.source)
                or session.get('mountpoint') != self.mountpoint or session.get('mount_identity') is not None
                or (source.st_dev, source.st_ino) != self.source_identity
                or session.get('source_identity') != {'device': source.st_dev, 'inode': source.st_ino}
                or source.st_uid != uid or not stat.S_ISDIR(source.st_mode)
                or target.st_uid != uid or not stat.S_ISDIR(target.st_mode) or stat.S_IMODE(target.st_mode) != 0
                or session.get('fence') != expected_fence):
            return False
        # The release command can archive a backend failure and return nonzero
        # after successfully restoring the exact original mountpoint.
        result = self.case.cleanup_operation('preferences-restore-detached-fence',
            [self.binary, 'unmount', '--type', 'cryptomator', str(self.source)],
            self.case.work, self.environment, timeout_seconds=30)
        if (result['status'] != 'completed' or self.case.retained
                or not self.closed('preferences-fence-released', cleanup=True)
                or directory_preferences.case_sessions(self.source, self.mountpoint)):
            return False
        restored = point.lstat()
        return ((restored.st_dev, restored.st_ino, restored.st_uid) == (target.st_dev, target.st_ino, uid)
                and stat.S_ISDIR(restored.st_mode) and stat.S_IMODE(restored.st_mode) == 0o700)

    def cleanup(self):
        try:
            if self.case.retained:
                return {'clean': False, 'problem': 'retained-command'}
            if self.initial_mounts is not None and not self.closed('preferences-cleanup-before', cleanup=True):
                table = self.mounts('preferences-cleanup-owned', cleanup=True)
                if mount_record(table, self.mountpoint) is not None:
                    if self.volume is None or self.observe('preferences-reconcile', cleanup=True) != self.volume:
                        return {'clean': False, 'problem': 'preferences mount ownership is unresolved'}
                    self.native('preferences-close-owned', self.close_arguments(), cleanup=True)
                if not self.closed('preferences-cleanup-after', cleanup=True):
                    return {'clean': False, 'problem': 'preferences mount release is unresolved'}
            if (self.backend == 'cryfs' and self.case.recipe['id'] == 'R07'
                    and (directory_preferences.case_sessions(self.source, self.mountpoint)
                         or directory_preferences.case_sessions(self.source.with_name('cancelled'), self.mountpoint))):
                return {'clean': False, 'problem': 'CryFS session ownership is unresolved'}
            if (self.case.status == 'FAIL' and self.backend == 'cryptomator' and self.source_identity is not None
                    and not self.restore_detached_fence()):
                return {'clean': False, 'problem': 'preferences fence restoration is unresolved'}
            return cleanup_private_trees(self.case)
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'clean': False, 'problem': str(error)}

    def payload(self, phase):
        inputs, case = self.inputs, self.case
        if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
            raise ValueError('Mac preferences worker differs from the frozen suite archive')
        program = ('import sys;sys.path.insert(0,sys.argv.pop(1));'
                   'from lurker_lab.suites.macos_preferences import main;raise SystemExit(main())')
        argv = [inputs.tools['python'], '-I', '-S', '-B', '-c', program, str(inputs.tools_archive)]
        request = {'schema': 1, 'phase': phase, 'mount': self.volume, 'work': str(case.work), 'compiled': self.compiled}
        result = case.operation(phase + '-preferences', argv, case.work, self.environment, timeout_seconds=120,
                                control_input=json_bytes(request))
        try:
            with Path(result['log']).open('rb') as stream:
                observation = load_json(stream.read(65537))
        except (ValueError, OSError):
            observation = {}
        case.add_evidence(phase + '-preferences-observation', observation)
        matched = False
        if result['exit'] == 0 and not case.retained:
            try:
                records = preferences_expected(phase, observation['records']['appledouble'])
                matched = observation == {'schema': 1, 'status': 'PASS', 'uid': self.identity.uid, 'phase': phase,
                                          'mount': self.volume, 'records': records}
            except (KeyError, TypeError, ValueError):
                pass
        case.check(phase + '-preferences-match', matched,
                   argv=argv, exit_value=result['exit'], duration_ms=result['duration_ms'], log=result['published_log'])

    def profile(self, cipher, backing_directory, secret):
        case = self.case
        before = read_directory_profile(self.source, cipher, backing_directory, self.backend)
        if self.backend != 'cryfs':
            case.add_evidence('directory-create-profile', before)
            case.check('native-create-profile-match', before['format'] == self.backend)
            case.check('created-vault-closed', self.closed('profile-closed'))
            return

        target = Path(self.mountpoint)
        target.mkdir(mode=0o700)
        underlay = mount_root_metadata(target.lstat())
        backend = trusted_path(Path(self.binary).parents[2] / CRYFS_BINARY)
        native = self.installed['files'].get(CRYFS_BINARY, {})
        case.check('cryfs-profile-source-ready', underlay['mode'] == 0o40700 and underlay['uid'] == self.identity.uid
                   and native.get('mode') == 0o755 and sha256_file(backend) == native['sha256']
                   and self.closed('profile-before'))
        env = trusted_path('/usr/bin/env')
        confirmed = native_cryfs_profile(self, secret, backend, env, self.source, target,
                                         platform_options=('-o', 'backend=fskit'))
        after = read_directory_profile(self.source, cipher, backing_directory, self.backend)
        case.add_evidence('directory-create-profile', {'config_before': before, 'config_after': after,
                                                       'confirmed_native_fields': confirmed})
        case.check('native-create-profile-match', before == after and confirmed == CRYFS_PROFILE_LINES)
        case.check('created-vault-closed', self.closed('profile-closed') and mount_root_metadata(target.lstat()) == underlay)

    def exercise(self, passphrase):
        case = self.case
        credential_entry = case.recipe['id'] == 'R07'
        if credential_entry:
            passphrase = credential_entry_secret()
        self.initial_mounts = sorted(self.mounts('preferences-before-mounts').splitlines())
        self.compiled, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        partition = self.native('preferences-backing-df', ['/bin/df', '-P', str(self.source.parent)]).decode('utf-8')
        backing_mount = self.probe.read_mount(containing_mount(partition))
        parent = self.source.parent
        backing_directory = {'path': str(parent), **mount_root_metadata(parent.lstat())}
        self.backing = self.backing_identity()
        case.add_evidence('preferences-backing', backing_mount | {'directory': self.backing})
        case.check('plain-apfs-backing', backing_mount['filesystem'] == 'apfs' and backing_mount['readonly'] is False
                   and backing_mount['root']['device'] == self.backing['device'] and self.backing['uid'] == self.identity.uid)
        self.terminal('create', 'create', [str(self.source)], passphrase)
        cipher = self.source.lstat()
        case.check('ciphertext-directory-owned', stat.S_ISDIR(cipher.st_mode) and cipher.st_uid == self.identity.uid
                   and cipher.st_dev == self.backing['device'])
        self.source_identity = (cipher.st_dev, cipher.st_ino)
        if case.recipe['id'] == 'V09':
            self.profile(mount_root_metadata(cipher), backing_directory, passphrase)
            return
        point = Path(self.mountpoint)
        point.mkdir(mode=0o700)
        underlay = mount_root_metadata(point.lstat())
        for phase in ('credential-open',) if credential_entry else PHASES:
            self.terminal(phase, 'mount', [str(self.source), self.mountpoint], passphrase)
            self.volume = self.observe(phase + '-mounted')
            case.check(phase + '-mount-identified', True)
            if not credential_entry:
                self.payload(phase)
            self.close(phase + '-close', phase + '-volume-before-close')
            case.check(phase + '-detached', self.closed(phase + '-released'))
            self.volume = None
        if credential_entry and case.recipe['parameters']['credential_refusals']:
            self.refuse_credentials(passphrase, mount_root_metadata(cipher), underlay)

    def refuse_credentials(self, secret, cipher, underlay):
        point = Path(self.mountpoint)

        def released(name):
            return (self.closed(name + '-closed') and self.backing_identity() == self.backing
                    and mount_root_metadata(self.source.lstat()) == cipher
                    and mount_root_metadata(point.lstat()) == underlay
                    and not directory_preferences.case_sessions(self.source, point)
                    and not directory_preferences.case_sessions(self.source.with_name('cancelled'), point))

        def argv(action, operands):
            return [self.binary, action, '--type', self.backend, *map(str, operands)]

        if not released('credential-before-refusals'):
            raise ValueError('The original closed CryFS fixture changed')
        directory_preferences.credential_refusals(self, self.source, point, secret, argv, released)


def macos_preferences_case(case, inputs, identity, state):
    backend = case.recipe['parameters']['backend']
    if case.recipe['id'] == 'R03':
        admit_image_case(case, identity, macos_worker_loss_policy_recipe(backend))
        case.block('setup', {'policy': 'physical-mac-happy-only', 'capability': 'directory-worker-loss'})
    expected = macos_preferences_recipe(backend)
    if case.recipe['id'] == 'R07':
        expected = (macos_credential_refusal_recipe(expected) if case.recipe['parameters']['credential_refusals']
                    else directory_credential_recipe(expected))
    elif case.recipe['id'] == 'V09':
        expected = macos_directory_profile_recipe(backend)
    admit_image_case(case, identity, expected)
    MacPreferencesLifecycle(case, inputs, identity, state, backend).run()


def main():
    try:
        data = sys.stdin.buffer.read(65537)
        if len(data) > 65536:
            raise ValueError('Mac preferences request exceeds its size limit')
        result = run_phase(load_json(data))
    except (OSError, ValueError, TypeError, KeyError) as error:
        sys.stdout.buffer.write(json_bytes({'status': 'FAIL', 'error': str(error)}))
        return 1
    sys.stdout.buffer.write(json_bytes(result))
    return 0
