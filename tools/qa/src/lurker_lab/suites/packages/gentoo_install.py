"""Connect Gentoo cases to the shared Linux receipt lifecycle."""

from lurker_lab.suites.linux.linux_install import cycle_linux, install_linux, native_action, restore_linux


def install_gentoo(case, inputs, identity, state, assets, transaction_id, lock):
    return install_linux(case, inputs, identity, state, assets, transaction_id, lock, 'gentoo')


def cycle_gentoo(case, inputs, identity, state):
    return cycle_linux(case, inputs, identity, state)


def restore_gentoo(case, inputs, identity, state):
    return restore_linux(case, inputs, identity, state)
