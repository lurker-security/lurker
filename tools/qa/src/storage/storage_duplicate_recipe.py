"""Freeze V05 duplicate opens of one native file vault."""

from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.linux.linux_btrfs_recipe import linux_btrfs_lifecycle_recipe


DUPLICATE_INPUTS = ('original', 'hardlink')
# A tracked file path is checked before the backend. An alias reaches the native check.
TRACKED_SESSION = 'Session is already mounted.'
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


def linux_duplicate_recipe(host, *, backend='luks'):
    recipe = linux_btrfs_lifecycle_recipe(host, 'V05', backend=backend)
    return duplicate_recipe(recipe, DUPLICATE_DIAGNOSTICS)


def bsd_duplicate_recipe(host, backend=None):
    from .storage_recipe import storage_smoke_recipe

    if host not in {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}:
        raise ValueError('File duplicate open requires its assigned BSD vault')
    recipe = storage_smoke_recipe(host, 'S03')
    if backend is not None and backend != recipe['parameters']['profile']['backend']:
        raise ValueError('File duplicate open requires the default BSD file backend')
    key = recipe['key'].replace('/S03/', '/V05/', 1).replace('/container/', '/inner/', 1)
    recipe.update(id='V05', key=key, suite='storage')
    return duplicate_recipe(recipe, {'native-session-held': 'Container has an active or recoverable BSD session; close it first.'})


def duplicate_recipe(recipe, diagnostics):
    recipe['parameters']['private_diagnostics'] = {
        f'duplicate-{label}': dict(diagnostics) for label in DUPLICATE_INPUTS
    }
    recipe['parameters']['private_diagnostics']['duplicate-original']['tracked-session'] = TRACKED_SESSION
    offset = next(index for index, item in enumerate(recipe['assertions'])
                  if item['id'] == 'namespace-source-chain-stable') + 1
    recipe['assertions'][offset:offset] = [assertion(name) for name in DUPLICATE_ASSERTIONS]
    return recipe
