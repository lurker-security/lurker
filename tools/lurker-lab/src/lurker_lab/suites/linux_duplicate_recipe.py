"""Freeze V05 duplicate opens of one Linux LUKS2 source inode."""

from .catalog import LINUX, assertion
from .storage_recipe import storage_smoke_recipe


DUPLICATE_INPUTS = ('original', 'hardlink')
DUPLICATE_DIAGNOSTICS = {
    'source-lock-held': 'Container is already in use or another operation is starting.',
    'loop-already-attached': 'Container is already attached to a kernel loop device.',
}
DUPLICATE_ASSERTIONS = (
    'duplicate-installed-source-match', 'duplicate-fixture-ready',
    *(f'duplicate-{label}-{check}' for label in DUPLICATE_INPUTS
      for check in ('terminal-protocol', 'refused', 'original-mount-stable', 'payload-unchanged')),
    'duplicate-leaves-retired',
)


def linux_duplicate_recipe(host):
    if host not in LINUX:
        raise ValueError('V05 LUKS2 requires a native Linux host')
    recipe = storage_smoke_recipe(host, 'S03')
    recipe.update(key=f'{host}/V05/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default',
                  id='V05', suite='storage')
    recipe['parameters']['private_diagnostics'] = {
        f'duplicate-{label}': dict(DUPLICATE_DIAGNOSTICS) for label in DUPLICATE_INPUTS
    }
    offset = next(index for index, item in enumerate(recipe['assertions'])
                  if item['id'] == 'namespace-source-chain-stable') + 1
    recipe['assertions'][offset:offset] = [assertion(name) for name in DUPLICATE_ASSERTIONS]
    return recipe
