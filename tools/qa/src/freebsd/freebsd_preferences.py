"""Run installed directory engines on their assigned plain FreeBSD backing."""

import errno
import os
from pathlib import Path
import platform

from lurker_lab.suites.bsd.bsd_directory_lifecycle import bsd_directory_lifecycle_recipe, run_bsd_directory_case
from lurker_lab.suites.bsd.bsd_worker_loss import BSDWorkerLoss, bsd_worker_loss_recipe
from lurker_lab.suites.directories.cryfs_profile import cryfs_profile_recipe, inspect_cryfs_create_profile
from lurker_lab.suites.directories.directory_busy import directory_busy_recipe
from lurker_lab.suites.directories.directory_credential_recipe import directory_credential_recipe
from lurker_lab.suites.directories.directory_duplicate import directory_duplicate_recipe
from lurker_lab.suites.directories.directory_profile import directory_profile_recipe

from lurker_lab.suites.directories.directory_preferences import (DirectoryPreferences, case_sessions, directory_destination_recipe,
                                    directory_preferences_recipe, directory_wrong_credential_recipe,
                                    registered_native_mount_matches,
                                    writable_freebsd_preferences_mount)
from .freebsd_backing_case import PEFS_TOOLS
from .freebsd_folder_close import retire_stopped_session
from .freebsd_plain_ufs2 import (FREEBSD_EXT4_FORMAT, FREEBSD_FUSE_BACKINGS, FREEBSD_PLAIN_BACKINGS,
                                administrator_plain_ufs2_source)
from .freebsd_state import storage_restored
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import bounded_regular_file, json_bytes, load_json
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.packages.pkg_guard import root_path
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


OPERATION = 'freebsd-preferences'
BACKENDS = (*DIRECTORY_ENGINES, 'pefs')
CRYFS_BINARY = Path('/usr/local/libexec/lurker/backends/cryfs')


def freebsd_preferences_recipe(backend):
    if backend not in BACKENDS:
        raise ValueError('FreeBSD R02 requires an assigned directory engine')
    return directory_preferences_recipe('freebsd', backend, 'ufs2', OPERATION)


def freebsd_worker_loss_recipe(backend):
    if backend not in DIRECTORY_ENGINES:
        raise ValueError('FreeBSD R03 requires a supervised directory engine')
    return bsd_worker_loss_recipe(freebsd_preferences_recipe(backend))


def freebsd_directory_lifecycle_recipe(backend, filesystem='ufs2'):
    if (filesystem not in FREEBSD_PLAIN_BACKINGS or backend not in BACKENDS
            or backend == 'pefs' and filesystem in FREEBSD_FUSE_BACKINGS):
        raise ValueError('FreeBSD V02 requires an admitted backing and its assigned engine')
    base = directory_preferences_recipe('freebsd', backend, filesystem, OPERATION)
    recipe = bsd_directory_lifecycle_recipe(base)
    if filesystem != 'ufs2':
        recipe['parameters']['filesystem'] = filesystem
    return recipe


def freebsd_directory_profile_recipe(backend):
    preferences = freebsd_preferences_recipe(backend)
    profile_recipe = cryfs_profile_recipe if backend == 'cryfs' else directory_profile_recipe
    return profile_recipe(preferences)


def registered_mount_matches(identity, mount):
    if not isinstance(identity, str) or not identity:
        return False
    if not identity.startswith('freebsd-fsid:'):
        prefix = f"{mount['source']} on {mount['mountpoint']} ({mount['filesystem']}"
        return identity.startswith(prefix + ',') or identity == prefix + ')'
    return registered_native_mount_matches(identity, mount, 'freebsd')


def close_pending_session(fixture, intent=None, terminal=None):
    """Release a verified managed startup with no native mount."""
    from lurker_lab.common.mount_paths import mount_root_metadata
    from lurker_lab.common.records import bounded_regular_file, load_json
    from lurker_lab.suites.storage.storage_inventory import case_sessions

    if (fixture.backend != 'cryptomator' or fixture.original_mount is not None or fixture.case.retained
            or fixture.backing_action('observe', 'pending-backing', cleanup=True) != fixture.backing
            or mount_root_metadata(fixture.vault.lstat()) != fixture.cipher
            or mount_root_metadata(fixture.point.lstat()) != fixture.underlay):
        return False
    session, = case_sessions(fixture.vault, fixture.point)
    if (session['schema'] != 2 or session['managed']['protocol'] != 1 or session.get('fence') is not None
            or session['readonly'] is not False or session['mount_identity'] is not None
            or session['mounted_directory'] is not None
            or session['managed_underlay'] != {name: fixture.underlay[name] for name in ('device', 'inode')}
            or not fixture.adapter.directory_processes(fixture.vault, fixture.point, fixture.backend, fixture.cipher)
            or fixture.mounted() or case_sessions(fixture.vault, fixture.point) != [session]):
        return False
    if all(fixture.adapter.process(session[role]['pid'], fixture.probe) == {'absent': True}
           for role in ('process', 'supervisor')):
        if terminal is None:
            name = next((path for path in reversed(fixture.case.evidence) if path.endswith('-terminal.json')), None)
            if name is None:
                return False
            terminal = load_json(bounded_regular_file(fixture.case.result_root / name, 4 * 1024 * 1024))
        return retire_stopped_session(fixture, session, terminal, intent)
    if intent is not None:
        intent.mkdir(mode=0o700)
    result = fixture.case.cleanup_operation('preferences-close-owned', fixture.cli_argv('unmount', [fixture.vault]),
                                            fixture.case.work, fixture.environment, timeout_seconds=120)
    return result['status'] == 'completed' and result['exit'] == 0 and not fixture.case.retained


class FreeBSDPreferences(DirectoryPreferences):
    filesystem = 'ufs2'
    reboot_backing = False
    close_pending_session = close_pending_session

    def storage_restored(self, before, after):
        return storage_restored(before, after, zfs=self.filesystem == 'zfs')

    def __init__(self, case, inputs, identity, state, owner, *, after_reboot=False):
        super().__init__(case, inputs, identity, state, owner, after_reboot=after_reboot)
        self.filesystem = case.recipe['parameters'].get('filesystem', 'ufs2')
        if self.cli != '/usr/local/bin/lurker':
            raise ValueError('FreeBSD preferences require the native installed CLI')
        try:
            self.sudo, _ = administrator_file(identity.sudo)
            self.admin = administrator_python()
            if self.backend == 'pefs':
                for name in PEFS_TOOLS:
                    administrator_file(name)
            if self.filesystem in FREEBSD_FUSE_BACKINGS:
                formatter, mounter = FREEBSD_FUSE_BACKINGS[self.filesystem]
                for name in (formatter[0], mounter, '/usr/sbin/fstyp'):
                    administrator_file(name)
            elif self.filesystem == 'ext4':
                administrator_file(FREEBSD_EXT4_FORMAT[0])
            elif self.filesystem == 'hammer2':
                for name in ('/usr/local/sbin/newfs_hammer2', '/usr/local/sbin/mount_hammer2',
                             '/usr/local/sbin/hammer2', '/boot/modules/hammer2.ko'):
                    administrator_file(name)
            elif self.filesystem == 'zfs':
                for name in ('/sbin/zpool', '/sbin/zfs'):
                    administrator_file(name)
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': f'freebsd.{self.filesystem}-preferences-tools', 'problem': str(error)})
        self.program = administrator_plain_ufs2_source(self.filesystem, allow_reboot=self.reboot_backing)
        self.compiled, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment, after_reboot=after_reboot)
        self.installed = state['installed']

    def exercise_create_profile(self, secret):
        if self.backend == 'cryfs':
            inspect_cryfs_create_profile(self, secret, CRYFS_BINARY, self.installed, root_path)
        else:
            super().exercise_create_profile(secret)

    def cli_argv(self, action, operands):
        command = super().cli_argv(action, operands)
        return [self.sudo, '-n', '--', *command] if self.backend == 'pefs' else command

    def close_owned_mount(self):
        # A startup failure can leave a mount before the CLI records its identity.
        if self.original_mount is None and self.backend == 'cryptomator':
            sessions = case_sessions(self.vault, self.point)
            if len(sessions) == 1 and sessions[0]['mount_identity'] is None:
                return self.close_failed_mount()
        if self.backend == 'cryfs':
            if f'evidence/{self.case.prefix}-cryfs-profile-terminal.json' in self.case.evidence:
                return self.close_failed_mount(profile=True)
            try:
                self.probe.read_mount(str(self.point))
            except OSError as error:
                if error.errno != errno.ENXIO or self.original_mount is not None:
                    raise
                return self.close_failed_mount()
        return super().close_owned_mount()

    def close_failed_mount(self, *, profile=False):
        from .freebsd_folder_close import close_program, profile_failure

        expect_session = not profile
        try:
            if (self.backing_action("observe", "failed-mount-backing", cleanup=True) != self.backing
                    or mount_root_metadata(self.vault.lstat()) != self.cipher or self.session_remains() != expect_session):
                return False
            request = dict(backend=self.backend, point=str(self.point), source=str(self.vault), uid=self.identity.uid,
                           device=self.backing["directory"]["device"],
                           sha256=self.installed["files"]["usr/local/bin/lurker"]["sha256"])
            if profile:
                name = f"evidence/{self.case.prefix}-cryfs-profile-terminal.json"
                if name not in self.case.evidence:
                    return False
                terminal = load_json(bounded_regular_file(self.case.result_root / name, 65536))
                if (terminal["argv"][-4:] != ["-o", "ro", str(self.vault), str(self.point)]
                        or profile_failure(terminal) is None):
                    return False
                request["profile"] = [terminal["guardian"]["pid"], terminal["process"]["pid"]]
            result = self.case.cleanup_operation("failed-mount-close", [self.admin, "-I", "-S", "-B", "-c", close_program()],
                                                 self.case.work, self.environment, timeout_seconds=420,
                                                 control_input=json_bytes(request))
            return (result["status"] == "completed" and result["exit"] == 0 and not self.case.retained
                    and load_json(bounded_regular_file(result["log"], 4096)) == dict(closed=True, source=str(self.vault)))
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.case.add_evidence("failed-mount-close-error", {"problem": str(error)})
            return False

    def observe_mount(self):
        current = self.probe.read_mount(str(self.point))
        backing = self.backing['backing']
        if self.filesystem in {'ext4', 'hammer2', 'zfs'} or self.filesystem in FREEBSD_FUSE_BACKINGS:
            native = self.probe.read_mount(backing['row']['target'])
            if (native['source'] != backing['row']['source'] or native['filesystem'] != backing['row']['type']
                    or native['readonly'] is not False or native['root'] != backing['root']):
                raise ValueError('FreeBSD backing descriptor differs from the original writable mount')
            backing_id = native['mount_id']
        else:
            backing_id = backing['superblock']['mount_id']
        if (self.cipher is None or mount_root_metadata(self.vault.lstat()) != self.cipher
                or current['root']['uid'] != self.identity.uid
                or not writable_freebsd_preferences_mount(current, self.backend)
                or current['mount_id'] == backing_id):
            raise ValueError('FreeBSD plaintext mount differs from the original directory vault')
        if self.backend == 'pefs':
            if current['source'] != str(self.vault):
                raise ValueError('PEFS mounted a different ciphertext directory')
        else:
            [session] = case_sessions(self.vault, self.point)
            if (session['backend'] != self.backend or session['source'] != str(self.vault) or session['mountpoint'] != str(self.point)
                    or session['source_identity'] != {name: self.cipher[name] for name in ('device', 'inode')}
                    or session['mounted_directory'] != {name: current['root'][name] for name in ('device', 'inode')}
                    or not registered_mount_matches(session['mount_identity'], current)):
                raise ValueError('FreeBSD session differs from the native folder mount')
        return current


class FreeBSDWorkerLoss(BSDWorkerLoss, FreeBSDPreferences):
    pass


def freebsd_preferences_case(case, inputs, identity, state, owner, archive=None):
    expected = freebsd_preferences_recipe(case.recipe['parameters']['backend'])
    implementation = FreeBSDPreferences
    if case.recipe['id'] == 'V02':
        expected = freebsd_directory_lifecycle_recipe(case.recipe['parameters']['backend'],
                                                      case.recipe['parameters'].get('filesystem', 'ufs2'))
    elif case.recipe['id'] == 'R03':
        expected = freebsd_worker_loss_recipe(case.recipe['parameters']['backend'])
        implementation = FreeBSDWorkerLoss
    elif case.recipe['id'] == 'R07':
        expected = directory_credential_recipe(expected)
    elif case.recipe['id'] == 'V04':
        expected = directory_wrong_credential_recipe(expected)
    elif case.recipe['id'] == 'V05':
        expected = directory_duplicate_recipe(expected)
    elif case.recipe['id'] == 'V06':
        expected = directory_busy_recipe(expected)
    elif case.recipe['id'] == 'V07':
        expected = directory_destination_recipe(expected)
    elif case.recipe['id'] == 'V09':
        expected = freebsd_directory_profile_recipe(case.recipe['parameters']['backend'])
    if (identity.system != 'FreeBSD' or platform.system() != 'FreeBSD' or identity.host_id != 'freebsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('FreeBSD preferences require the original assigned login and recipe')
    return run_bsd_directory_case(implementation(case, inputs, identity, state, owner), archive)
