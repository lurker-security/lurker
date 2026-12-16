"""L03 replaces a closed LUKS2 file and refuses replacement while it is open."""

from lurker_lab.suites.planning.catalog import assertion
from .linux_btrfs_recipe import linux_btrfs_lifecycle_recipe
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_duplicate_recipe import DUPLICATE_DIAGNOSTICS


CREDENTIALS = ('passphrase', 'keyfile')
CLOSED_ASSERTIONS = (
    'force-closed-original-ready', 'force-closed-terminal-protocol', 'force-closed-exit',
    'force-closed-atomic-publication', 'force-closed-original-unchanged', 'force-closed-new-header',
    'force-closed-native-resources-unchanged',
)
OPEN_ASSERTIONS = (
    'force-open-original-ready', 'force-open-terminal-protocol', 'force-open-refused',
    'force-open-native-storage-unchanged', 'force-open-payload-unchanged',
)


def linux_force_recipe(host, credential='passphrase'):
    if credential not in CREDENTIALS:
        raise ValueError('L03 requires a passphrase or a binary keyfile')
    recipe = linux_btrfs_lifecycle_recipe(host, 'L03', backend='luks')
    recipe.update(key=recipe['key'].replace('/passphrase/', f'/{credential}/'), suite='platform')
    case_key(recipe['key'])
    parameters = recipe['parameters']
    parameters.update(force=True, private_diagnostics={'force-open': dict(DUPLICATE_DIAGNOSTICS)})
    if credential == 'keyfile':
        parameters['profile'].update(credential='keyfile', cli_prompt_policy='no-prompt')
        parameters.update(credential_generation='random-binary-32-bytes', credential_storage='private-files',
                          input_channel='private-binary-keyfile')
    additions = {'create-exit': CLOSED_ASSERTIONS, 'namespace-source-chain-stable': OPEN_ASSERTIONS}
    if credential == 'keyfile':
        additions.update({'mountpoint-admitted': ('binary-keyfiles-private',),
                          'source-identity-stable': ('binary-keyfiles-unchanged',)})
    steps = []
    for item in recipe['assertions']:
        steps.append(item)
        steps.extend(assertion(name, 0 if name == 'force-closed-exit' else True)
                     for name in additions.get(item['id'], ()))
    recipe['assertions'] = steps
    return recipe
