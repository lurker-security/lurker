"""S02 installed helper smoke recipe and explicit physical Mac policy."""

from lurker_lab.common.inventory import HOST_IDS
from .catalog import LINUX, assertion, key_for
from .helper_protocol import helper_capabilities


def helper_system(host):
    if host not in HOST_IDS:
        raise ValueError('unknown native helper host')
    return 'Linux' if host in LINUX else {'freebsd':'FreeBSD', 'netbsd':'NetBSD', 'openbsd':'OpenBSD',
                                        'dragonflybsd':'DragonFly', 'macos':'Darwin'}[host]


def helper_smoke_recipe(host):
    system = helper_system(host)
    happy = host == 'macos'
    assertions = [assertion(name) for name in ('installed-artifact-match', 'installed-helper-admitted',
                                              'storage-inventory-readable', 'capabilities-completed')]
    assertions += [assertion('capabilities-exit', 0), assertion('capabilities-json'), assertion('capabilities-match')]
    if not happy:
        assertions += [assertion('invalid-request-completed'), assertion('invalid-request-exit', 0),
                       assertion('invalid-request-json'), assertion('invalid-request-refused')]
    assertions += [assertion(name) for name in ('private-home-unchanged', 'installed-source-unchanged', 'storage-unchanged')]
    return {'schema':1, 'key':key_for(host, 'S02'), 'id':'S02', 'host':host, 'suite':'smoke',
            'operation':'helper-smoke', 'artifact_kind':'installed', 'timeout_seconds':600,
            'requires':[key_for(host, 'B05')], 'fixture':'installed', 'privilege':'login-user',
            'phase':'exercise', 'cleanup':'inventory-unchanged',
            'parameters':{'system':system, 'capabilities':helper_capabilities(system), 'happy_only':happy,
                          'invalid_request_policy':'excluded-physical-mac' if happy else 'required'},
            'assertions':assertions}
