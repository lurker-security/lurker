"""Check unrelated-account access through the original BSD file-vault mount."""

import errno
import inspect
import os
from pathlib import Path
import pwd

from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from .bsd_reader_admin import bounded_regular_file
from lurker_lab.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_FIXTURE_BASE
from lurker_lab.suites.freebsd.freebsd_storage_fixture import FREEBSD_STORAGE_FIXTURE_BASE
from lurker_lab.suites.file_crypto.isolation_authority import native_guards
from lurker_lab.suites.macos import macos_guard
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.netbsd.netbsd_storage_fixture import NETBSD_FIXTURE_BASE
from lurker_lab.suites.openbsd.openbsd_storage_fixture import OPENBSD_FIXTURE_BASE
from lurker_lab.suites.storage.payload_files import PAYLOAD_DIRECTORY
from lurker_lab.suites.storage.payload_fixture import drop_control_user


BASES = {'FreeBSD': FREEBSD_STORAGE_FIXTURE_BASE, 'NetBSD': NETBSD_FIXTURE_BASE,
         'OpenBSD': OPENBSD_FIXTURE_BASE, 'DragonFly': DRAGONFLY_FIXTURE_BASE}
ACTIONS = ('open-root', 'open-payload-directory', 'open-page-read', 'open-page-write')
TRAVERSAL_CONTROL = b'Lurker traversal control\n'


def process_groups():
    import ctypes
    import os
    import sys

    if sys.platform != 'darwin':
        return os.getgroups()
    # Python selects Darwin's directory-service group list on modern SDKs.
    # The plain C symbol reports the process groups established by setgroups.
    native = ctypes.CDLL(None).getgroups
    native.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32)]
    native.restype = ctypes.c_int
    count = native(0, None)
    if not 0 <= count <= 128:
        raise ValueError('Mac process groups exceed their native bound')
    groups = (ctypes.c_uint32 * count)()
    if native(count, groups) != count:
        raise ValueError('Mac process group list changed during the native observation')
    return list(groups)


def bsd_access_record(descriptor, mount, observed_parent, *, observe_groups=None):
    import os

    payload = mount + '/' + PAYLOAD_DIRECTORY
    page = payload + '/page.txt'
    names = (mount, payload, page, page)
    directory_flags = os.O_RDONLY | os.O_DIRECTORY
    flags = (directory_flags, directory_flags, os.O_RDONLY, os.O_WRONLY)
    common = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    observations = {}
    for action, name, mode in zip(ACTIONS, names, flags):
        try:
            target = os.open(name, mode | common, dir_fd=descriptor)
        except OSError as error:
            observations[action] = error.errno
        else:
            observations[action] = 0
            os.close(target)
    groups = os.getgroups() if observe_groups is None else observe_groups()
    return {'parent': observed_parent, 'uid': os.getuid(), 'euid': os.geteuid(), 'gid': os.getgid(),
            'egid': os.getegid(), 'groups': groups, 'observations': observations}


def probe_bsd_access(request):
    import os
    from pathlib import Path
    import pwd
    import re

    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'owner_gid', 'mount_root'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or type(request['owner_gid']) is not int or request['owner_gid'] < 0):
        raise ValueError('BSD access requires its original native fixture request')
    owner = guard_owner(request['lock'])
    parent = root_path(Path(BASE) / request['transaction'], True)
    claim = load_json(root_path(parent / 'journal/claim.json', single=True).read_bytes())
    state = load_json(root_path(parent / 'journal/state.json', single=True).read_bytes())
    mountpoint = parent / 'mnt'
    if (claim['lock'] != owner or claim['transaction'] != request['transaction'] or claim['gid'] != request['owner_gid']
            or claim['mountpoint'] != str(mountpoint) or state['status'] != 'open' or state['next_phase'] != 2
            or state['current_chain']['mount']['root'] != request['mount_root']
            or mount_root_metadata(mountpoint.lstat()) != request['mount_root']):
        raise ValueError('BSD access requires the original mount at the final reopen')
    expected_parent = mount_root_metadata(parent.lstat())
    foreign = pwd.getpwnam('nobody')
    if foreign.pw_uid in {0, owner['uid']} or foreign.pw_gid in {0, request['owner_gid']}:
        raise ValueError('BSD access requires a distinct unprivileged account')
    drop_control_user(foreign)
    os.chdir(parent)
    descriptor = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        observed_parent = mount_root_metadata(os.fstat(descriptor))
        if observed_parent != expected_parent:
            raise ValueError('BSD unrelated user did not reach the original parent directory')
        return bsd_access_record(descriptor, 'mnt', observed_parent)
    finally:
        os.close(descriptor)


def probe_bsd_directory_access(request, *, mount_leaf='mount', trusted_parent=False, allow_confirmed_reboot=False):
    import os
    import pwd

    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'parent'}
            or type(request['schema']) is not int or request['schema'] != 1):
        raise ValueError('BSD directory access requires its original traversal request')
    if allow_confirmed_reboot:
        guard_owner(request['lock'], allow_confirmed_reboot=True)
    else:
        guard_owner(request['lock'])
    owner = request['lock']
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open('.', flags)
    try:
        expected = mount_root_metadata(os.fstat(descriptor))
        required = (0, 0o40755) if trusted_parent else (owner['uid'], 0o40711)
        if expected != request['parent'] or (expected['uid'], expected['mode']) != required:
            raise ValueError('BSD directory access requires the assigned traversal directory')
        foreign = pwd.getpwnam('nobody')
        if foreign.pw_uid in {0, owner['uid']} or foreign.pw_gid in {0, expected['gid']}:
            raise ValueError('BSD directory access requires a distinct unprivileged account')
        drop_control_user(foreign, observe_groups=process_groups)
        marker = os.open('traversal-control', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=descriptor)
        with os.fdopen(marker, 'rb') as control:
            if control.read(len(TRAVERSAL_CONTROL) + 1) != TRAVERSAL_CONTROL:
                raise ValueError('Unrelated user did not read the assigned traversal control')
        return bsd_access_record(descriptor, mount_leaf, expected, observe_groups=process_groups)
    finally:
        os.close(descriptor)


def administrator_bsd_access_source(system, *, directory=False, mount_leaf='mount', trusted_parent=False,
                                    allow_confirmed_reboot=False):
    if system not in BASES and (system != 'Darwin' or not directory):
        raise ValueError('BSD access requires an assigned file fixture')
    if mount_leaf not in ('mount', 'mnt') or not directory and mount_leaf != 'mount':
        raise ValueError('BSD access requires its fixed plaintext directory name')
    if trusted_parent and (system != 'FreeBSD' or not directory or mount_leaf != 'mount'):
        raise ValueError('administrator-owned directory access requires the assigned FreeBSD guardian fixture')
    if allow_confirmed_reboot and (system not in BASES or not directory
                                   or mount_leaf != 'mount' or trusted_parent):
        raise ValueError('Reboot access requires an assigned BSD directory fixture')
    if system == 'Darwin':
        authority = (macos_guard.trusted_path, macos_guard.boot_fields, macos_guard.guard_owner)
    else:
        guards = native_guards(system)
        boot = (guards.boot_fields, guards.boot_matches) if system in {'FreeBSD', 'DragonFly'} else (guards.boot_identity,)
        if allow_confirmed_reboot:
            boot += (guards.confirmed_pkg_handoff if system in {'FreeBSD', 'DragonFly'} else confirmed_bsd_handoff,)
        authority = (guards.root_path, *boot, guards.guard_owner)
    probe = probe_bsd_directory_access if directory else probe_bsd_access
    arguments = f'load_json(raw), mount_leaf={mount_leaf!r}' if directory else 'load_json(raw)'
    if trusted_parent:
        arguments += ', trusted_parent=True'
    if allow_confirmed_reboot:
        arguments += ', allow_confirmed_reboot=True'
    functions = (unique_object, reject_constant, load_json, *authority,
                 mount_root_metadata, drop_control_user, process_groups, bsd_access_record, probe)
    source = ('import json,sys\n' + f'BASE = {BASES.get(system)!r}\nACTIONS = {ACTIONS!r}\nPAYLOAD_DIRECTORY = {PAYLOAD_DIRECTORY!r}\n'
              + f'TRAVERSAL_CONTROL = {TRAVERSAL_CONTROL!r}\n'
              + '\n'.join(inspect.getsource(function) for function in functions))
    return source + '''
try:
    raw = sys.stdin.buffer.read(8193)
    if len(raw) > 8192:
        raise ValueError('BSD access request exceeds its bound')
    print(json.dumps(ACCESS_PROBE, sort_keys=True))
except (OSError, ValueError, KeyError, TypeError) as error:
    print(json.dumps({'error_type': type(error).__name__}))
    raise SystemExit(1)
'''.replace('ACCESS_PROBE', f'{probe.__name__}({arguments})')


def unrelated_bsd_access_denied(value, parent, uid, gid, *, allow_root_read=False):
    if not isinstance(value, dict) or set(value) != {'parent', 'uid', 'euid', 'gid', 'egid', 'groups', 'observations'}:
        return False
    actions = value['observations']
    permitted = {errno.EACCES, errno.EPERM}
    return (value['parent'] == parent and value['uid'] == value['euid'] == uid and value['gid'] == value['egid'] == gid
            and all(type(value[name]) is int for name in ('uid', 'euid', 'gid', 'egid'))
            and value['groups'] in ([], [gid]) and isinstance(actions, dict) and set(actions) == set(ACTIONS)
            and all(type(error) is int and (error in permitted or action == 'open-root' and allow_root_read and error == 0)
                    for action, error in actions.items()))


def observe_unrelated_bsd_access(case, fixture, guard):
    user = pwd.getpwnam('nobody')
    mount = guard.check(writable=True)
    parent = mount_root_metadata(Path(guard.path).parent.lstat())
    request = {'schema': 1, 'lock': fixture.owner, 'transaction': fixture.transaction,
               'owner_gid': fixture.claim['gid'], 'mount_root': mount['root']}
    argv = [fixture.identity.sudo, '-n', '--', fixture.python, '-I', '-S', '-B', '-c',
            administrator_bsd_access_source(fixture.identity.system)]
    result = case.operation('bsd-unrelated-access', argv, case.work, fixture.environment,
                            timeout_seconds=30, control_input=json_bytes(request))
    value = None
    if result['status'] == 'completed' and result['exit'] == 0 and not case.retained:
        value = load_json(bounded_regular_file(result['log'], 4096))
        if guard.check(writable=True) != mount:
            raise ValueError('BSD access check lost its original mount')
    case.add_evidence('bsd-unrelated-access-observation', {'observed': value})
    return unrelated_bsd_access_denied(value, parent, user.pw_uid, user.pw_gid)
