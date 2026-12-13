"""Build and independently audit the native Gentoo repository bundle."""

from lurker_lab.build.linux_build import build_linux


def build_gentoo(case, inputs, identity, state, assets):
    return build_linux(case, inputs, identity, state, assets, 'gentoo')
