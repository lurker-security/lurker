"""Build and independently audit the native Arch package."""

from .linux_build import build_linux


def build_arch(case, inputs, identity, state, assets):
    return build_linux(case, inputs, identity, state, assets, 'arch')
