"""Freeze V06 normal close with a live Linux LUKS/Btrfs mount consumer."""

from .catalog import assertion
from .linux_btrfs_recipe import linux_btrfs_lifecycle_recipe


BUSY_CLOSE_ASSERTIONS = (
    'busy-close-installed-source-match', 'busy-close-fixture-ready', 'busy-close-consumer-admitted',
    'busy-close-terminal-protocol', 'busy-close-refused', 'busy-close-native-storage-unchanged',
    'busy-close-payload-unchanged', 'busy-close-consumer-released',
)


def linux_busy_recipe(host, *, backend='luks'):
    recipe = linux_btrfs_lifecycle_recipe(host, 'V06', backend=backend)
    recipe['parameters']['private_diagnostics'] = {
        'busy-close': {'unmount-refused': 'Failed to unmount filesystem failed.', 'target-busy': 'target is busy'},
    }
    offset = next(index for index, item in enumerate(recipe['assertions'])
                  if item['id'] == 'namespace-source-chain-stable') + 1
    recipe['assertions'][offset:offset] = [assertion(name) for name in BUSY_CLOSE_ASSERTIONS]
    return recipe
