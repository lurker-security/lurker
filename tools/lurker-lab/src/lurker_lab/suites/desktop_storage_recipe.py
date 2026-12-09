"""S06 installed Linux desktop lifecycle with native payload and source checks."""

from .catalog import DIMENSIONS, LINUX, assertion, key_for
from .mounted_namespace import NAMESPACE_ACTIONS
from .mounted_payload import payload_actions
from .payload_spec import storage_sources
from .storage_commands import default_storage_profile


def desktop_storage_recipe(host):
    if host not in LINUX:
        raise ValueError('desktop storage currently requires an assigned Linux host')
    values = dict.fromkeys(DIMENSIONS, 'none')
    values.update(backend='luks', filesystem='btrfs', role='container', source='file', privilege='mixed',
                  frontend='desktop', credential='passphrase', cipher='aes', variant='x11-default')
    key = '/'.join((host, 'S06', *(values[name] for name in DIMENSIONS)))
    names = ['installed-artifact-match', 'installed-desktop-admitted', 'installed-helper-admitted',
             'software-renderer-build', 'pinned-inputs-match', 'storage-inventory-readable',
             'source-parent-admitted', 'mountpoint-admitted', 'display-observer-compiled',
             'create-input-completed', 'created-source-owned', 'created-backend-match']
    for phase in ('write', 'append', 'verify'):
        names += ['open-' + phase + '-' + name for name in
                  ('input-completed', 'source-chain-match', 'mount-identity-match', 'caller-match', 'writable', 'volume-list-updated')]
        names += ['payload-' + phase + '-' + action for action in payload_actions(phase)]
        names.append('payload-' + phase + '-source-chain-stable')
        if phase == 'write':
            names += ['namespace-' + action for action in NAMESPACE_ACTIONS]
            names.append('namespace-source-chain-stable')
        names += ['close-' + phase + '-' + name for name in
                  ('input-completed', 'native-resources-released', 'volume-list-refreshed')]
    names += ['source-identity-stable', 'desktop-input-workflow-completed', 'original-desktop-closed',
              'helper-executions-proven', 'helper-processes-closed', 'private-home-unchanged', 'installed-source-unchanged',
              'native-inventory-restored', 'cleanup-complete']
    return {'schema': 1, 'key': key, 'id': 'S06', 'host': host, 'suite': 'smoke', 'operation': 'desktop-storage',
            'artifact_kind': 'installed', 'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')],
            'fixture': 'encrypted-file', 'privilege': 'mixed', 'phase': 'exercise',
            'cleanup': 'release-desktop-and-owned-storage', 'assertions': [assertion(name) for name in names],
            'parameters': {'profile': default_storage_profile(host), 'inputs': storage_sources(), 'frontend': 'desktop',
                'display': 'private-authenticated-x11', 'backend': 'winit-software', 'ui_profile': 'light-1340x860-100',
                'credential_storage': 'memory-only', 'input_channel': 'private-x11-stdin', 'output_policy': 'withhold',
                'helper_observation': 'exact-inode-fanotify-seven-phases', 'namespace': True,
                'payload_phases': ['write', 'append', 'verify'], 'application_signals': 'forbidden'}}
