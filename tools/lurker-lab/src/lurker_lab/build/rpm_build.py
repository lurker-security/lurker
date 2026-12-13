"""Build and independently audit the native Fedora or openSUSE RPM."""

from lurker_lab.build.linux_build import build_linux


def build_rpm(case, inputs, identity, state, assets):
    return build_linux(case, inputs, identity, state, assets, 'rpm')
