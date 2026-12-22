"""Observe OpenBSD mounts, disk DUIDs, vnode devices and softraid inventory."""

import argparse
from pathlib import Path
import platform
import re
import stat

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.common.openbsd_guard import root_path
from lurker_lab.common.recipes.pkg_inputs import administrator_file


def reboot_inventory_matches(before, after):
    def mount(row):
        # The OpenBSD memory filesystem reports the PID of its new server after boot.
        if row['type'] == 'mfs' and row['target'] == '/tmp' and re.fullmatch('mfs:[1-9][0-9]*', row['source']):
            return row | {'source': None}
        return row

    def valid(inventory):
        return (inventory.get('valid') is True and isinstance(inventory.get('mounts'), list)
                and all(isinstance(row, dict) and all(isinstance(row.get(field), str)
                        for field in ('source', 'target', 'type')) for row in inventory['mounts']))

    return (valid(before) and valid(after)
            and all(before[name] == after[name] for name in ('disks', 'vnodes', 'softraid'))
            and list(map(mount, before['mounts'])) == list(map(mount, after['mounts'])))


def parse_disks(content):
    if not isinstance(content, str) or '\r' in content or '\0' in content:
        raise ValueError('OpenBSD disk inventory has ambiguous separators')
    rows = content.removesuffix('\n').split(',')
    result, names = [], set()
    if len(rows) > 65536:
        raise ValueError('OpenBSD disk inventory exceeds its bound')
    for row in rows:
        match = re.fullmatch(r'([a-z][a-z0-9]*[0-9]+):([0-9a-f]{16})?', row)
        if match is None or match[1] in names:
            raise ValueError('OpenBSD disk inventory is empty, duplicated or ambiguous')
        names.add(match[1])
        result.append({'device': match[1], 'duid': match[2]})
    return sorted(result, key=lambda row: row['device'])


def vnode_nodes():
    root = root_path('/dev', True)
    nodes, units = [], set()
    for path in root.iterdir():
        match = re.fullmatch(r'r?vnd([0-9]+)[a-p]', path.name)
        if match is None:
            continue
        info = path.lstat()
        if info.st_uid != 0 or not (stat.S_ISBLK(info.st_mode) or stat.S_ISCHR(info.st_mode)):
            raise ValueError('OpenBSD vnode node has an unsafe owner or type')
        number = int(match[1])
        if number > 65535:
            raise ValueError('OpenBSD vnode device number exceeds its bound')
        units.add(number)
        nodes.append({'path': str(path), 'device': info.st_dev, 'inode': info.st_ino,
                      'rdev': info.st_rdev, 'mode': stat.S_IMODE(info.st_mode), 'gid': info.st_gid})
    if not nodes or len(nodes) > 65536 or len(units) > 4096:
        raise ValueError('OpenBSD vnode device inventory is absent or exceeds its bound')
    return [f'vnd{number}' for number in sorted(units)], sorted(nodes, key=lambda row: row['path'])


def observe(sudo, journal):
    if platform.system() != 'OpenBSD' or sudo != '/usr/local/bin/sudo':
        raise ValueError('OpenBSD storage observation requires its native host and fixed OS sudo')
    root_path(sudo, single=True)
    journal = Path(journal)
    journal.mkdir(mode=0o700)
    tools = (sudo, '/sbin/mount', '/sbin/sysctl', '/sbin/vnconfig', '/sbin/bioctl')
    hashes = {name: administrator_file(name)[1] for name in tools}

    def query(label, argv):
        value = native_query(journal, label, argv, timeout=30, limit=1024**2)
        if value['exit'] != 0 or value['stderr']['bytes']:
            raise ValueError('OpenBSD native storage query failed or produced a diagnostic: '+label)
        return Path(value['stdout']['path']).read_text()

    mounts = parse_native_mounts(query('mounts', ['/sbin/mount']), 'OpenBSD')
    disks = parse_disks(query('disks', ['/sbin/sysctl', '-n', 'hw.disknames']))
    units, nodes = vnode_nodes()
    if not {row['device'] for row in disks if re.fullmatch('vnd[0-9]+', row['device'])} <= set(units):
        raise ValueError('OpenBSD vnode device inventory omits a kernel disk')
    vnodes = []
    for name in units:
        content = query(name, [sudo, '-n', '/sbin/vnconfig', '-l', name]).removesuffix('\n')
        if not content.startswith(name+': ') or any(char in content for char in '\r\n\0'):
            raise ValueError('OpenBSD vnode observation omits its sole requested identity')
        vnodes.append({'device': name, 'observation': content})
    # -i displays controller information. An empty successful listing means
    # the fixed softraid0 controller currently has no volumes to display.
    raid = query('softraid', [sudo, '-n', '/sbin/bioctl', '-i', 'softraid0'])
    if any(ord(char) < 32 and char not in '\n\t' for char in raid):
        raise ValueError('OpenBSD softraid inventory contains ambiguous control bytes')
    if vnode_nodes() != (units, nodes):
        raise ValueError('OpenBSD vnode device nodes changed during observation')
    for name, expected in hashes.items():
        administrator_file(name, expected)
    return {'schema': 1, 'valid': True, 'mounts': mounts, 'disks': disks, 'vnodes': vnodes, 'nodes': nodes,
            'softraid': {'controller': 'softraid0', 'listing': raid}, 'tools': hashes}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sudo', required=True)
    parser.add_argument('--journal', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if any(path.exists() or path.is_symlink() for path in (args.journal, args.output)):
        parser.error('OpenBSD storage journal and output must be new paths')
    try:
        result, code = observe(args.sudo, args.journal), 0
    except NativeProbeTimeout as error:
        result, code = {'schema': 1, 'valid': False, 'timed_out': True, 'retained': error.activity,
                        'error': 'native OpenBSD storage child exceeded its observation deadline'}, 124
    except (OSError, ValueError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
