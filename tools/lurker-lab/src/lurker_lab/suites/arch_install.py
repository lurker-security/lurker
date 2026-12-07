"""Connect Arch cases to the shared Linux receipt lifecycle."""

from .linux_install import cycle_linux, install_linux, native_action, restore_linux


def install_arch(case, inputs, identity, state, assets, transaction_id, lock):
    return install_linux(case, inputs, identity, state, assets, transaction_id, lock, 'arch')


def cycle_arch(case, inputs, identity, state):
    return cycle_linux(case, inputs, identity, state)


def restore_arch(case, inputs, identity, state):
    return restore_linux(case, inputs, identity, state)
