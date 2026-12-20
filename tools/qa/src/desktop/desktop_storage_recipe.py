"""S06 installed desktop lifecycle with native payload and source checks."""

from lurker_lab.suites.planning.catalog import DIMENSIONS, LINUX, assertion, key_for
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_commands import default_storage_profile
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


X11_STORAGE_HOSTS = LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}


def desktop_storage_recipe(host):
    mac = host == 'macos'
    if not mac and host not in X11_STORAGE_HOSTS:
        raise ValueError('desktop storage requires a supported native host')
    profile = default_storage_profile(host)
    values = dict.fromkeys(DIMENSIONS, 'none')
    values.update(backend=profile['backend'], filesystem=profile['filesystem'], role='container', source='file',
                  privilege='login-user' if mac else 'mixed',
                  frontend='desktop', credential='passphrase', cipher='aes', variant='macos-default' if mac else 'x11-default')
    key = '/'.join((host, 'S06', *(values[name] for name in DIMENSIONS)))
    names = ['installed-artifact-match', 'installed-desktop-admitted', 'installed-helper-admitted',
             'pinned-inputs-match', 'storage-inventory-readable',
             'source-parent-admitted', 'mountpoint-admitted', 'display-observer-compiled',
             'create-input-completed', 'created-source-owned']
    if mac:
        names.remove('display-observer-compiled')
        names.insert(names.index('storage-inventory-readable'), 'display-input-approved')
    if host != 'openbsd':
        names.append('created-backend-match')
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
            'fixture': 'encrypted-file', 'privilege': values['privilege'], 'phase': 'exercise',
            'cleanup': 'release-desktop-and-owned-storage', 'assertions': [assertion(name) for name in names],
            'parameters': {'profile': profile, 'inputs': storage_sources(), 'frontend': 'desktop',
                'display': 'macos-console' if mac else 'private-authenticated-x11',
                'backend': 'winit-software', 'ui_profile': 'macos-1160x820' if mac else '1160x820-100',
                'credential_storage': 'memory-only', 'input_channel': 'pid-coregraphics' if mac else 'private-x11-stdin', 'output_policy': 'withhold',
                'helper_observation': ('exact-installed-path-eslogger-seven-phases' if mac else
                                       'exact-installed-path-ktrace-seven-phases' if host not in LINUX
                                       else 'exact-inode-fanotify-seven-phases'), 'namespace': True,
                'payload_phases': ['write', 'append', 'verify'], 'application_signals': 'forbidden'}}


def desktop_handoff_recipe(host):
    desktop = desktop_storage_recipe(host)
    cli = storage_smoke_recipe(host, 'S03')
    desktop_steps, cli_steps = desktop['assertions'], cli['assertions']
    display, installed = ({step['id']: offset for offset, step in enumerate(steps)}
                          for steps in (desktop_steps, cli_steps))
    steps = desktop_steps[:display['create-input-completed' if host == 'macos' else 'display-observer-compiled']]
    steps += cli_steps[installed['create-installed-source-match']:installed['open-append-installed-source-match']]
    if host != 'macos':
        steps.append(desktop_steps[display['display-observer-compiled']])
    steps += desktop_steps[display['open-append-input-completed']:display['open-verify-input-completed']]
    steps += desktop_steps[display['desktop-input-workflow-completed']:display['installed-source-unchanged']]
    steps.append(assertion('frontend-handoff-bound'))
    steps += cli_steps[installed['open-verify-installed-source-match']:]
    key = desktop['key'].replace('/S06/', '/R06/', 1).replace('/desktop/', '/cli-desktop-cli/', 1)
    case_key(key)
    parameters = cli['parameters'] | desktop['parameters'] | {
        'frontend': 'cli-desktop-cli', 'input_channel': 'private-hidden-terminal-and-x11-stdin',
        'helper_observation': ('exact-installed-path-ktrace-desktop-open-close' if host not in LINUX
                               else 'exact-inode-fanotify-desktop-open-close'),
    }
    if host == 'macos':
        parameters.update(input_channel='private-hidden-terminal-and-pid-coregraphics',
                          helper_observation='exact-installed-path-eslogger-desktop-open-close')
    return desktop | {'id': 'R06', 'key': key, 'suite': 'regression', 'timeout_seconds': 3600,
                      'parameters': parameters, 'assertions': steps}
