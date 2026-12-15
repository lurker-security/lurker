"""Keep all three DragonFly directory vaults open across one Y07 guest reboot."""

from copy import copy
import hashlib
import os
import platform
import secrets

from lurker_lab.common.records import atomic_bytes
from lurker_lab.common.dragonfly_mapper import LOAD
from lurker_lab.suites.bsd.bsd_directory_access import bsd_directory_access_and_features
from lurker_lab.suites.bundles import regular_bytes
from lurker_lab.suites.directories.directory_lifecycle import exercise_directory_lifecycle
from .dragonfly_directory_reboot import DragonFlyDirectoryReboot, dragonfly_directory_reboot_recipe
from .dragonfly_plain_partition import same_reopened_assignment
from .dragonfly_preferences import dragonfly_plain_assignment
from .dragonfly_preferences_observer import dragonfly_preferences_observer, dragonfly_preferences_paths
from lurker_lab.suites.freebsd.freebsd_reboot_case import RebootCasePending
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_reboot_case import begin_storage_reboot_case
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import NativeMountProbe
from lurker_lab.suites.storage.payload_spec import payload_expectations
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES
from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = 'dragonfly-combined-reboot'


def dragonfly_combined_reboot_recipe():
    base = dragonfly_directory_reboot_recipe(DIRECTORY_ENGINES[0])
    steps = base['assertions']
    names = [step['id'] for step in steps]

    def per_engine(begin, end):
        return [step | {'id': engine + '-' + step['id']} for engine in DIRECTORY_ENGINES
                for step in steps[names.index(begin):names.index(end)]]

    checks = steps[:names.index('create-terminal-protocol')]
    checks.extend(per_engine('create-terminal-protocol', 'open-fixture-ready-for-reboot'))
    checks.extend(steps[names.index('open-fixture-ready-for-reboot'):names.index('original-ciphertext-directory')])
    checks.extend(per_engine('original-ciphertext-directory', 'installed-source-unchanged'))
    checks.extend(steps[names.index('installed-source-unchanged'):])
    return base | {'id': 'Y07', 'key': PLATFORM_REBOOT_KEYS['dragonflybsd'], 'operation': OPERATION,
                   'suite': 'platform', 'fixture': 'assigned-gpt-partition', 'timeout_seconds': 600,
                   'parameters': base['parameters'] | {'backend': 'none', 'engines': list(DIRECTORY_ENGINES),
                                                       'assigned_partition': True, 'native_virtual_disk': True},
                   'assertions': checks}


class EngineCase:
    """Namespace the ordinary directory lifecycle's evidence in one ordered receipt."""

    def __init__(self, case, engine):
        self.case, self.prefix = case, engine + '-'
        self.work, self.recipe, self.retained = case.work, case.recipe, case.retained

    def check(self, name, *args, **kwargs):
        return self.case.check(self.prefix + name, *args, **kwargs)

    def command(self, name, *args, **kwargs):
        return self.case.command(self.prefix + name, *args, **kwargs)

    def add_evidence(self, name, value):
        return self.case.add_evidence(self.prefix + name, value)

    def operation(self, name, *args, **kwargs):
        return self.case.operation(self.prefix + name, *args, **kwargs)

    def private_terminal_operation(self, name, *args, **kwargs):
        return self.case.private_terminal_operation(self.prefix + name, *args, **kwargs)


class CombinedReboot(DragonFlyDirectoryReboot):
    append_mount = None

    def record_append_mount(self, phase, mount):
        if phase == 'append':
            self.append_mount = mount

    def engine(self, name):
        lifecycle = copy(self)
        lifecycle.backend = name
        lifecycle.case = EngineCase(self.case, name)
        token = self.transaction + '-' + name
        lifecycle.vault, lifecycle.point = dragonfly_preferences_paths(token)
        lifecycle.read = dragonfly_preferences_observer(self.owner, token, allow_confirmed_reboot=True)
        lifecycle.probe = NativeMountProbe(self.compiled, dragonfly_authority=lifecycle.observe_native_mount)
        return lifecycle

    def payload_request(self, phase, mount):
        return super().payload_request(phase, mount) | {'transaction': self.transaction + '-' + self.backend}

    def backing_action(self, action, label, *, cleanup=False):
        result = super().backing_action(action, label, cleanup=cleanup)
        if self.backend in DIRECTORY_ENGINES:
            return result | result['engines'][self.backend]
        return result

    def cleanup(self, before):
        case = self.case
        try:
            for engine in reversed(self.engines):
                if case.retained:
                    return False, False
                if engine.probe.mount_present(str(engine.point)):
                    mounted = engine.observe_mount()
                    if engine.append_mount is not None and mounted != engine.append_mount:
                        raise ValueError('DragonFly append mount changed before cleanup')
                    closed = case.cleanup_operation(engine.backend + '-close-owned', engine.close_argv(),
                                                    case.work, self.environment)
                    if closed['exit'] != 0 or case.retained or engine.probe.mount_present(str(engine.point)):
                        return False, False
                if engine.session_remains():
                    return False, False
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('combined-release-error', {'problem': str(error)})
            return False, False
        return super().cleanup(before)

    def start(self):
        self.prepare_backing()
        records = {}
        for engine in self.engines:
            name = engine.backend
            engine.backing = self.backing | self.backing['engines'][name]
            secret = secrets.token_urlsafe(24).encode('ascii')
            exercise_directory_lifecycle(engine, secret, bsd_directory_access_and_features, reboot=True,
                                         mount_observations=engine.record_append_mount)
            records[name] = {'underlay': engine.underlay, 'underlay_fsid': engine.underlay_fsid,
                             'cipher': engine.cipher, 'mount': engine.append_mount,
                             'credential_sha256': hashlib.sha256(secret).hexdigest()}
            atomic_bytes(self.case.work / ('reboot-credential-' + name), secret)
        try:
            ready = (self.backing['boot'] == self.identity.boot
                     and self.backing_action('observe', 'shared-backing-before-reboot') == self.backing
                     and all(engine.append_mount is not None and engine.observe_mount() == engine.append_mount
                             for engine in self.engines))
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.case.add_evidence('shared-backing-before-reboot-error', {'problem': str(error)})
            ready = False
        self.case.check('open-fixture-ready-for-reboot', ready)
        return {'backing': self.backing, 'engines': records, 'files': payload_expectations('append')}

    def resume(self, checkpoint, before):
        case = self.case
        try:
            if before.get('valid') is not True or checkpoint['files'] != payload_expectations('verify'):
                raise ValueError('Missing DragonFly storage inventory or changed payload expectations')
            for engine in self.engines:
                record = checkpoint['engines'][engine.backend]
                if (engine.probe.mount_present(str(engine.point)) or engine.session_remains()
                        or record['mount']['mountpoint'] != str(engine.point)
                        or os.statvfs(engine.point).f_fsid != record['underlay_fsid']
                        or mount_root_metadata(engine.point.lstat()) != record['underlay']):
                    raise ValueError('DragonFly plaintext mount, session or changed mountpoint remains')
            self.backing = self.backing_action('reopen', 'reboot-reopen-backing')
            released = (self.backing['boot'] == self.identity.boot
                        and same_reopened_assignment(checkpoint['backing'], self.backing))
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('reboot-reopen-error', {'problem': str(error)})
            released = False
        case.check('original-reboot-resources-released', released)
        for engine in self.engines:
            name = engine.backend
            record = checkpoint['engines'][name]
            engine.backing = self.backing | self.backing['engines'][name]
            engine.cipher = mount_root_metadata(engine.vault.lstat())
            expected = record['cipher'] | {'device': engine.backing['directory']['device']}
            engine.case.add_evidence('original-ciphertext-directory', {'expected': expected, 'observed': engine.cipher})
            engine.case.check('original-ciphertext-directory', engine.cipher == expected)
            secret = regular_bytes(case.work, 'reboot-credential-' + name)
            if hashlib.sha256(secret).hexdigest() != record['credential_sha256']:
                raise ValueError('DragonFly directory credential differs from its original case')
            exercise_directory_lifecycle(engine, secret, bsd_directory_access_and_features, resumed=True)


def dragonfly_combined_reboot_case(case, context):
    identity, inputs, state = (context[name] for name in ('identity', 'inputs', 'state'))
    expected = dragonfly_combined_reboot_recipe()
    if (identity.system != 'DragonFly' or platform.system() != 'DragonFly' or identity.host_id != 'dragonflybsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Y07 requires its original DragonFly login and recipe')
    after_reboot = begin_storage_reboot_case(case, context)
    assignment = dragonfly_plain_assignment(case, context['assigned_devices'])
    fixture = CombinedReboot(case, inputs, identity, state, context['lock'], assignment=assignment, after_reboot=after_reboot)
    fixture.engines = [fixture.engine(name) for name in DIRECTORY_ENGINES]
    if not after_reboot:
        prepare_storage_case_inputs(case, context['archive'])
    waiting = False
    before = {'valid': False}
    try:
        # The assigned disk's idle check includes the stock device mapper.
        prefix = 'reboot-' if after_reboot else ''
        result = case.operation(prefix + 'enable-dragonfly-mapper',
                                [identity.sudo, '-n', '--', '/bin/sh', '-c', LOAD, 'lurker-lab-dragonfly-mapper'],
                                case.work, fixture.environment, timeout_seconds=60)
        if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
            if after_reboot:
                case.check('original-reboot-resources-released', False)
            case.block('setup', {'capability': 'setting.dragonfly.device-mapper'})
        _, before = capture_storage(case, inputs, identity, fixture.environment, prefix + 'directory-storage-before')
        if not after_reboot:
            if before.get('valid') is not True:
                case.block('setup', {'capability': 'native-storage-inventory'})
            case.check('native-inventory-readable', True)
            checkpoint = fixture.start()
            waiting = True
            raise RebootCasePending(checkpoint)
        fixture.resume(context['reboot_checkpoint'], before)
        installed = installed_package_unchanged(state)
        case.add_evidence('reboot-directory-installed-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
    finally:
        if not waiting and case.cleanup != 'not-needed':
            retired, stable = fixture.finish_cleanup(before)
            if case.cleanup == 'clean':
                for name in DIRECTORY_ENGINES:
                    (case.work / ('reboot-credential-' + name)).unlink(missing_ok=True)
    case.check('plain-hammer2-retired', retired)
    case.check('native-inventory-restored', stable)
    case.check('cleanup-complete', case.cleanup == 'clean')
