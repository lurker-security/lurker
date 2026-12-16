"""Freeze normal reboot cases for Linux encrypted files with Btrfs."""

from lurker_lab.suites.planning.catalog import assertion
from .linux_btrfs_recipe import linux_btrfs_lifecycle_recipe


OPERATION = 'linux-storage-reboot'
BACKENDS = ('luks', 'luks1', 'veracrypt')


def linux_reboot_recipe(host, *, backend='luks'):
    recipe = linux_btrfs_lifecycle_recipe(host, 'V10', backend=backend)
    return file_reboot_recipe(recipe, OPERATION)


def file_reboot_recipe(recipe, operation):
    recipe.update(operation=operation, timeout_seconds=2400)
    recipe['parameters'].update(namespace=False, credential_storage='private-case-file-across-reboot')
    steps = []
    for step in recipe['assertions']:
        identifier = step['id']
        if identifier.startswith(('namespace-', 'close-append-')):
            continue
        steps.append(step)
        if identifier == 'payload-append-source-chain-stable':
            steps.extend(assertion(name) for name in ('open-fixture-ready-for-reboot', 'normal-reboot-confirmed',
                         'reboot-installed-artifact-match', 'original-reboot-resources-released'))
    recipe['assertions'] = steps
    return recipe
