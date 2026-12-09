"""Freeze V06 normal close with a live Linux LUKS2/Btrfs mount consumer."""

from .catalog import LINUX, assertion
from .storage_recipe import storage_smoke_recipe


BUSY_CLOSE_ASSERTIONS = (
    'busy-close-installed-source-match', 'busy-close-fixture-ready', 'busy-close-consumer-admitted',
    'busy-close-terminal-protocol', 'busy-close-refused', 'busy-close-native-storage-unchanged',
    'busy-close-payload-unchanged', 'busy-close-consumer-released',
)


def linux_busy_recipe(host):
    if host not in LINUX:
        raise ValueError('V06 LUKS2 requires a native Linux host')
    recipe = storage_smoke_recipe(host, 'S03')
    recipe.update(key=f'{host}/V06/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default',
                  id='V06', suite='storage')
    recipe['parameters']['private_diagnostics'] = {
        'busy-close': {'unmount-refused': 'Failed to unmount filesystem failed.', 'target-busy': 'target is busy'},
    }
    offset = next(index for index, item in enumerate(recipe['assertions'])
                  if item['id'] == 'namespace-source-chain-stable') + 1
    recipe['assertions'][offset:offset] = [assertion(name) for name in BUSY_CLOSE_ASSERTIONS]
    return recipe
