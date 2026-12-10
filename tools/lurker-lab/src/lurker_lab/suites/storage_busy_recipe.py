"""Freeze V06 ordinary close and R04 configured close on native file vaults."""

from .catalog import assertion
from .linux_btrfs_recipe import linux_btrfs_lifecycle_recipe
from .storage_recipe import storage_smoke_recipe


BUSY_CLOSE_ASSERTIONS = (
    'busy-close-installed-source-match', 'busy-close-fixture-ready', 'busy-close-consumer-admitted',
    'busy-close-terminal-protocol', 'busy-close-refused', 'busy-close-native-storage-unchanged',
    'busy-close-payload-unchanged', 'busy-close-consumer-released',
)


def linux_busy_recipe(host, *, backend='luks', identifier='V06'):
    if identifier not in {'V06', 'R04'} or (identifier == 'R04' and backend != 'luks'):
        raise ValueError('Configured close requires the default Linux native vault')
    recipe = linux_btrfs_lifecycle_recipe(host, identifier, backend=backend)
    return busy_close_recipe(recipe, 'Failed to unmount filesystem failed.', 'target is busy')


def bsd_configured_close_recipe(host):
    if host not in {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}:
        raise ValueError('Configured close requires an implemented BSD native vault')
    recipe = storage_smoke_recipe(host, 'S03')
    recipe.update(id='R04', key=recipe['key'].replace('/S03/', '/R04/', 1))
    return busy_close_recipe(recipe, '/sbin/umount failed', 'Device busy')


def busy_close_recipe(recipe, unmount_refused, target_busy):
    recipe['parameters']['private_diagnostics'] = {
        'busy-close': {'unmount-refused': unmount_refused, 'target-busy': target_busy},
    }
    offset = next(index for index, item in enumerate(recipe['assertions'])
                  if item['id'] == 'namespace-source-chain-stable') + 1
    recipe['assertions'][offset:offset] = [assertion(name) for name in BUSY_CLOSE_ASSERTIONS]
    if recipe['id'] == 'R04':
        recipe['suite'] = 'regression'
        preceding = 'created-source-owned' if recipe['host'] == 'openbsd' else 'created-backend-match'
        offset = next(index for index, item in enumerate(recipe['assertions']) if item['id'] == preceding) + 1
        recipe['assertions'].insert(offset, assertion('configured-source-protected'))
    return recipe
