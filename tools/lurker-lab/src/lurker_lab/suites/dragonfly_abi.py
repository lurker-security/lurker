"""Compatibility imports for historical DragonFly source rounds."""

from lurker_lab.common.dragonfly_recipe import OPERATION, dragonfly_abi_recipe


def run_dragonfly_abi(case, inputs, identity, roots):
    from lurker_lab.build.dragonfly_abi import run_dragonfly_abi as run
    return run(case, inputs, identity, roots)
