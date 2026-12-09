"""S03/S04 frozen lifecycle expectations; registration requires every native adapter."""

from .catalog import DIMENSIONS, assertion, key_for
from .helper_protocol import helper_capabilities
from .mounted_namespace import NAMESPACE_ACTIONS
from .mounted_payload import payload_actions
from .payload_spec import storage_sources
from .schema import case_key
from .storage_commands import default_storage_profile


def storage_case_recipe(host, identifier):
    if identifier == 'R01':
        from .sqlite_recipe import sqlite_profile_recipe
        return sqlite_profile_recipe(host)
    if identifier == 'N01':
        from .netbsd_recovery_recipe import netbsd_recovery_recipe
        return netbsd_recovery_recipe(host)
    return storage_smoke_recipe(host, identifier)


def storage_smoke_key(host, identifier):
    profile=default_storage_profile(host)
    if identifier not in {'S03','S04'}:raise ValueError('unknown default-container smoke case')
    values=dict.fromkeys(DIMENSIONS,'none')
    values.update(backend=profile['backend'],filesystem=profile['filesystem'],role='container',source='file',
                  privilege='login-user' if host=='macos' else 'mixed',frontend='cli' if identifier=='S03' else 'helper',
                  credential='passphrase',cipher='aes',variant='happy-only' if host=='macos' else 'default')
    key='/'.join((host,identifier,*(values[name] for name in DIMENSIONS)))
    case_key(key)
    return key


def storage_command_assertions(frontend, label):
    if frontend not in {'cli','helper'}:raise ValueError('unknown installed storage frontend')
    result=[assertion(label+'-installed-source-match'),assertion(label+'-completed'),
            assertion(label+'-private-protocol-valid'),assertion(label+'-exit',0)]
    if frontend=='helper':
        result += [assertion(label+'-'+name) for name in ('response-json-valid','response-ok','response-error-absent','stderr-empty')]
    return result


def storage_smoke_recipe(host, identifier):
    profile=default_storage_profile(host);key=storage_smoke_key(host,identifier)
    helper=identifier=='S04';frontend='helper' if helper else 'cli'
    steps=[assertion('installed-artifact-match')]
    if helper:steps.append(assertion('installed-helper-admitted'))
    steps += [assertion(name) for name in ('pinned-inputs-match','storage-inventory-readable',
                                          'source-parent-admitted','mountpoint-admitted')]
    if helper:
        steps += [assertion('capabilities-completed'),assertion('capabilities-exit',0),
                  assertion('capabilities-json-valid'),assertion('capabilities-match')]
    steps += storage_command_assertions(frontend,'create')
    steps += [assertion('created-source-owned'),assertion('created-backend-match')]
    for phase in ('write','append','verify'):
        steps += storage_command_assertions(frontend,'open-'+phase)
        steps += [assertion('open-'+phase+'-'+name) for name in
                  ('source-chain-match','mount-identity-match','caller-match','writable')]
        steps += [assertion('payload-'+phase+'-'+action) for action in payload_actions(phase)]
        steps += [assertion('payload-'+phase+'-source-chain-stable')]
        if phase=='write':
            steps += [assertion('namespace-'+action) for action in NAMESPACE_ACTIONS]
            steps += [assertion('namespace-source-chain-stable')]
        steps += storage_command_assertions(frontend,'close-'+phase)
        steps += [assertion('close-'+phase+'-'+name) for name in ('original-processes-terminal','native-resources-released')]
    steps += [assertion(name) for name in ('source-identity-stable','installed-source-unchanged',
                                          'native-inventory-restored','cleanup-complete')]
    parameters={'profile':profile,'inputs':storage_sources(),'frontend':frontend,
                'create_selection':'explicit-native-helper' if helper else 'implicit-native-cli',
                'first_open_selection':'explicit-native','reopen_selection':'auto',
                'credential_generation':'url-safe-random-32-bytes','credential_storage':'memory-only',
                'input_channel':'private-json-pipe' if helper else 'private-hidden-terminal',
                'output_policy':'withhold','force':False,'filesystem_option':None,
                'access_mode_option':None,'namespace':True,'payload_phases':['write','append','verify']}
    if helper:parameters['capabilities']=helper_capabilities(profile['system'])
    return {'schema':1,'key':key,'id':identifier,'host':host,'suite':'smoke',
            'operation':'helper-storage' if helper else 'cli-storage','artifact_kind':'installed',
            'timeout_seconds':7200,'requires':[key_for(host,'B05')],'fixture':'encrypted-file',
            'privilege':'login-user' if host=='macos' else 'mixed','phase':'exercise',
            'cleanup':'release-owned-storage','parameters':parameters,'assertions':steps}
