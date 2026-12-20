"""Exercise the installed OpenBSD CLI against native storage snapshots."""

import re

from lurker_lab.suites.bsd.bsd_smoke import capture_native_state
from lurker_lab.suites.freebsd.freebsd_smoke import exercise_cli
from .openbsd_storage import parse_disks
from lurker_lab.suites.schema import digest, fields


def validate_state(observed):
    fields(observed, 'schema valid mounts disks vnodes nodes softraid tools')
    for name in ('mounts', 'disks', 'vnodes', 'nodes'):
        if not isinstance(observed[name], list) or not observed[name]:
            raise ValueError('native OpenBSD observer omitted a storage inventory')
    for row in observed['mounts']:
        fields(row, 'source target type flags')
        if (any(not isinstance(row[name], str) or not row[name] for name in ('source', 'target', 'type'))
                or not row['target'].startswith('/') or not isinstance(row['flags'], list)
                or any(not isinstance(flag, str) or not flag for flag in row['flags'])):
            raise ValueError('native OpenBSD mount observation is malformed')
    for row in observed['disks']:
        fields(row, 'device duid')
        if not isinstance(row['device'], str) or not (row['duid'] is None or isinstance(row['duid'], str)):
            raise ValueError('native OpenBSD disk observation is malformed')
    if parse_disks(','.join(row['device']+':'+(row['duid'] or '') for row in observed['disks'])) != observed['disks']:
        raise ValueError('native OpenBSD disk observation lost its ordering or content identity')
    units, paths = set(), set()
    for row in observed['nodes']:
        fields(row, 'path device inode rdev mode gid')
        match = re.fullmatch(r'/dev/r?(vnd[0-9]+)[a-p]', row['path']) if isinstance(row['path'], str) else None
        if (match is None or row['path'] in paths
                or any(type(row[name]) is not int or row[name] < 0 for name in ('device', 'inode', 'rdev', 'mode', 'gid'))):
            raise ValueError('native OpenBSD vnode node has an invalid or duplicate identity')
        units.add(match[1])
        paths.add(row['path'])
    devices = set()
    for row in observed['vnodes']:
        fields(row, 'device observation')
        if (not isinstance(row['device'], str) or row['device'] not in units or row['device'] in devices
                or not isinstance(row['observation'], str) or not row['observation'].startswith(row['device']+': ')
                or any(char in row['observation'] for char in '\r\n\0')):
            raise ValueError('native OpenBSD vnode observation lost its sole requested identity')
        devices.add(row['device'])
    if devices != units:
        raise ValueError('native OpenBSD vnode observation omits device nodes')
    fields(observed['softraid'], 'controller listing')
    if observed['softraid']['controller'] != 'softraid0' or not isinstance(observed['softraid']['listing'], str):
        raise ValueError('native OpenBSD observer lost its fixed softraid controller')
    tools = {'/usr/local/bin/sudo', '/sbin/mount', '/sbin/sysctl', '/sbin/vnconfig', '/sbin/bioctl'}
    if not isinstance(observed['tools'], dict) or set(observed['tools']) != tools:
        raise ValueError('native OpenBSD observer omitted a protected native tool')
    for value in observed['tools'].values():
        digest(value)


def capture_state(case, inputs, identity, environment, label):
    return capture_native_state(case, inputs, identity, environment, label, 'OpenBSD', validate_state)


def cli_smoke(case, inputs, identity, state):
    if identity.system != 'OpenBSD':
        raise ValueError('this smoke adapter requires native OpenBSD observations')
    return exercise_cli(case, inputs, state, lambda current, build, environment, label:
                        capture_state(current, build, identity, environment, label))
