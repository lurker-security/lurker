"""Connect Fedora and openSUSE cases to the shared Linux receipt lifecycle."""

from lurker_lab.suites.linux.linux_install import cycle_linux, install_linux, native_action, restore_linux


def install_rpm(case, inputs, identity, state, assets, transaction_id, lock):
    return install_linux(case, inputs, identity, state, assets, transaction_id, lock, 'rpm')


def cycle_rpm(case, inputs, identity, state):
    return cycle_linux(case, inputs, identity, state)


def restore_rpm(case, inputs, identity, state):
    return restore_linux(case, inputs, identity, state)
