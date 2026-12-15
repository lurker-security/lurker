"""Connect Arch cases to the shared Linux receipt lifecycle."""

from pathlib import Path

from .arch_program import PACMAN
from lurker_lab.suites.linux.linux_install import cycle_linux, install_linux, native_action, restore_linux


def install_arch(case, inputs, identity, state, assets, transaction_id, lock):
    return install_linux(case, inputs, identity, state, assets, transaction_id, lock, 'arch')


def cycle_arch(case, inputs, identity, state):
    return cycle_linux(case, inputs, identity, state)


def restore_arch(case, inputs, identity, state):
    return restore_linux(case, inputs, identity, state)


def verify_arch_registration(case, inputs, package):
    """Verify the pre-existing pacman package before sharing its files across cases."""
    base = [PACMAN, '--config', '/etc/pacman.conf', '--color', 'never']

    def query(label, option):
        result = case.operation('existing-arch-' + label, [*base, option, 'lurker'],
                                inputs.source, inputs.environment, timeout_seconds=30)
        if result['exit'] != 0 or result['retained']:
            case.block('setup', {'capability': 'saved-arch-registration'})
        return Path(result['log']).read_text().splitlines()

    if query('version', '-Q') != ['lurker ' + package['version'] + '-1']:
        case.block('setup', {'capability': 'saved-arch-registration'})
    paths = query('file-list', '-Qql')
    expected = {'/' + name for name in package['files']}
    expected.update('/' + str(parent) + '/' for name in package['files']
                    for parent in Path(name).parents if parent.parts)
    if len(paths) != len(expected) or set(paths) != expected:
        case.block('setup', {'capability': 'saved-arch-registration'})
