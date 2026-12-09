"""Verify M05 for native VeraCrypt and both locally mounted directory engines."""

from .catalog import assertion
from .macos_directory_case import BACKINGS, MacDirectoryLifecycle, ROUTES, macos_directory_fixture, macos_directory_recipe
from .macos_guard import boot_fields
from .macos_guardian_evidence import mount_record
from .macos_image_case import admit_image_case
from .macos_reopen import MOUNTS, OPERATION, reopen_boot, reopen_payload
from .macos_ufs_rename import MacUfsRenameLifecycle, macos_ufs_rename_recipe
from .mount_probe import case_mount_probe
from .payload_spec import storage_sources
from .storage_case_inputs import prepare_storage_case_inputs


BACKENDS = ('veracrypt', *BACKINGS)


def macos_fuse_reopen_recipe(backend):
    if backend == 'veracrypt':
        base = macos_ufs_rename_recipe()
        checks = base['assertions'][:7]
        checks.insert(2, assertion('pinned-inputs-match'))
        requires = [base['key']]
    else:
        base = macos_directory_fixture(backend, 'M05', OPERATION)
        checks = base['assertions']
        requires = [macos_directory_recipe(backend)['key']] if backend in ROUTES else base['requires']
    checks.append(assertion('initial-boot-matched'))
    for label, _ in MOUNTS:
        checks.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 0),
                       assertion(label + '-volume-identified'), assertion(label + '-payload-matches'),
                       assertion(label + '-volume-before-close'), assertion(label + '-close-exit', 0),
                       assertion(label + '-detached')))
    if backend in BACKINGS:
        checks.append(assertion('backing-driver-retired'))
    checks.extend((assertion('final-boot-matched'), assertion('cleanup-complete')))
    case_key = base['key'].replace('/' + base['id'] + '/', '/M05/')
    if backend == 'veracrypt':
        case_key = case_key.removesuffix('/same-parent') + '/default'
    return base | {'id': 'M05', 'key': case_key, 'operation': OPERATION, 'timeout_seconds': 900,
                   'requires': requires, 'assertions': checks,
                   'parameters': base['parameters'] | {'inputs': storage_sources()}}


def fuse_reopens(lifecycle, source, passphrase):
    case = lifecycle.case
    original_boot = boot_fields(lifecycle.identity.boot)
    case.check('initial-boot-matched', reopen_boot(lifecycle, 'boot-before') == original_boot)
    for label, phase in MOUNTS:
        lifecycle.terminal(label, 'mount', [str(source), lifecycle.mountpoint], passphrase)
        lifecycle.volume = lifecycle.observe(label + '-mounted')
        mount = lifecycle.payload_mount()
        case.add_evidence(label + '-payload-mount', mount)
        case.check(label + '-volume-identified', True)
        reopen_payload(lifecycle, label, phase, mount, compiled=lifecycle.compiled)
        lifecycle.close(label + '-close', label + '-volume-before-close')
        case.check(label + '-detached', lifecycle.detached_after_close(label + '-after-close'))
        lifecycle.volume = None
    if lifecycle.backend in BACKINGS:
        case.check('backing-driver-retired', lifecycle.retire_backing('directory-retire'))
    case.check('final-boot-matched', reopen_boot(lifecycle, 'boot-after') == original_boot)


class MacVeraCryptReopen(MacUfsRenameLifecycle):
    def __init__(self, case, inputs, state, identity, archive):
        super().__init__(case, inputs, state, identity)
        self.payload_inputs = prepare_storage_case_inputs(case, archive)

    def exercise(self, passphrase):
        self.compiled, self.probe = case_mount_probe(self.case, self.inputs.tools['cc'], self.environment)
        self.create_vault(passphrase)
        fuse_reopens(self, self.source, passphrase)

    def payload_mount(self):
        mount = self.probe.read_mount(self.mountpoint)
        if (mount['filesystem'] != 'macfuse' or mount['readonly'] is not False
                or mount['root']['device'] != self.volume['mount_device']
                or not self.volume['native_mount'].startswith(mount['source'] + ' on ' + self.mountpoint + ' (')):
            raise ValueError('five-file workload does not hold the identified VeraCrypt UFS2 mount')
        return mount

    def detached_after_close(self, label):
        return self.detached(label)


class MacDirectoryReopen(MacDirectoryLifecycle):
    def __init__(self, case, inputs, state, identity, archive, backend):
        super().__init__(case, inputs, state, backend, archive)
        self.identity = identity

    def exercise(self, passphrase):
        self.create_backed_vault(passphrase)
        fuse_reopens(self, self.vault, passphrase)

    def payload_mount(self):
        return self.volume

    def detached_after_close(self, label):
        table = self.mounts(label)
        self.ensure_backing(table)
        return mount_record(table, self.mountpoint) is None


def macos_fuse_reopen_case(case, inputs, identity, state, archive):
    backend = case.recipe['parameters']['backend']
    admit_image_case(case, identity, macos_fuse_reopen_recipe(backend))
    if backend == 'veracrypt':
        MacVeraCryptReopen(case, inputs, state, identity, archive).run()
    else:
        MacDirectoryReopen(case, inputs, state, identity, archive, backend).run()
