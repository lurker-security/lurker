"""Observe native NetBSD mounts, disk names, vnode disks, CGD and modules."""

import argparse
from pathlib import Path
import platform
import re

from lurker_lab.common.records import atomic_json
from .native_probe import NativeProbeTimeout, native_query
from .netbsd_guard import root_path
from .pkg_inputs import administrator_file


def parse_mounts(content):
    result, targets = [], set()
    for line in content.splitlines():
        match = re.fullmatch(r'(\S+) on (/\S*) type ([A-Za-z0-9_.+-]+) \(([^\r\n()]*)\)', line)
        if match is None or match[2] in targets:
            raise ValueError('NetBSD native mount inventory has an ambiguous row or duplicate target')
        flags = match[4].split(', ') if match[4] else []
        if len(flags) != len(set(flags)) or any(not value or any(ord(char) < 32 for char in value) for value in flags):
            raise ValueError('NetBSD native mount inventory has an invalid flag set')
        targets.add(match[2])
        result.append({'source': match[1], 'target': match[2], 'type': match[3], 'flags': sorted(flags)})
    if not result or '/' not in targets:
        raise ValueError('NetBSD native mount inventory omits the system root')
    return sorted(result, key=lambda row: row['target'])


def parse_modules(content):
    lines = content.splitlines()
    if not lines or lines[0].split() != ['NAME', 'CLASS', 'SOURCE', 'FLAG', 'REFS', 'SIZE', 'REQUIRES']:
        raise ValueError('NetBSD native module inventory has an unknown header')
    result, names = [], set()
    for line in lines[1:]:
        row = line.split()
        if (len(row) != 7 or re.fullmatch('[A-Za-z0-9_.+-]+', row[0]) is None or row[0] in names
                or re.fullmatch('[a-z][a-z0-9_]*', row[1]) is None or row[2] not in {'builtin', 'boot', 'filesys'}
                or row[3] not in {'-', 'a', 'f', 'af', 'fa'} or re.fullmatch(r'-1|[0-9]+', row[4]) is None
                or re.fullmatch(r'-|[0-9]+', row[5]) is None
                or re.fullmatch(r'-|[A-Za-z0-9_][A-Za-z0-9_.+-]*(?:,[A-Za-z0-9_][A-Za-z0-9_.+-]*)*,?', row[6]) is None):
            raise ValueError('NetBSD native module inventory has an invalid or duplicate record')
        requires = [] if row[6] == '-' else row[6].removesuffix(',').split(',')
        if len(requires) != len(set(requires)):
            raise ValueError('NetBSD native module repeats a required module')
        names.add(row[0])
        # Reference counters change with ordinary process activity. The raw
        # journal retains them; configuration comparison uses module identity.
        result.append({'name': row[0], 'class': row[1], 'source': row[2], 'flags': [] if row[3] == '-' else sorted(row[3]),
                       'bytes': None if row[5] == '-' else int(row[5]), 'requires': sorted(requires)})
    if not result:
        raise ValueError('NetBSD native module inventory is empty')
    return sorted(result, key=lambda row: row['name'])


def device_units(kind):
    if kind not in {'vnd', 'cgd'}:
        raise ValueError('unknown NetBSD storage device kind')
    root_path('/dev', True)
    values = set()
    for path in Path('/dev').iterdir():
        match = re.fullmatch(r'r?'+kind+r'([0-9]+)[a-p]', path.name)
        if match and (path.is_block_device() or path.is_char_device()):
            values.add(int(match[1]))
    if not values or len(values) > 4096 or max(values) > 65535:
        raise ValueError('NetBSD native storage device nodes are absent or exceed their bound')
    return [kind+str(value) for value in sorted(values)]


def observe(sudo, journal):
    if platform.system() != 'NetBSD' or sudo != '/usr/pkg/bin/sudo':
        raise ValueError('NetBSD storage observation requires its native host and fixed OS sudo')
    root_path(sudo, single=True)
    journal = Path(journal)
    journal.mkdir(mode=0o700)
    tools = ('/sbin/mount', '/sbin/sysctl', '/sbin/modstat', '/usr/sbin/vndconfig', '/sbin/cgdconfig')
    hashes = {name: administrator_file(name)[1] for name in tools}

    def query(label, argv):
        value = native_query(journal, label, argv, timeout=30, limit=1024**2)
        if value['exit'] != 0 or value['stderr']['bytes']:
            raise ValueError('NetBSD native storage query failed or produced a diagnostic: '+label)
        return Path(value['stdout']['path']).read_text()

    mounts = parse_mounts(query('mounts', ['/sbin/mount']))
    disks = query('disks', ['/sbin/sysctl', '-n', 'hw.disknames']).split()
    if (not disks or len(disks) > 65536 or len(disks) != len(set(disks))
            or any(re.fullmatch('[A-Za-z][A-Za-z0-9]*', value) is None for value in disks)):
        raise ValueError('NetBSD native disk names are empty, duplicated or ambiguous')
    devices = {}
    for kind, command in (('vnd', '/usr/sbin/vndconfig'), ('cgd', '/sbin/cgdconfig')):
        devices[kind] = []
        units = device_units(kind)
        if not {name for name in disks if re.fullmatch(kind+'[0-9]+', name)} <= set(units):
            raise ValueError('NetBSD storage device-node inventory omits a kernel disk')
        for name in units:
            # Enumerate each node. Do not let a missing unit truncate a bulk list.
            text = query(name, [sudo, '-n', command, '-l', name]).rstrip('\n')
            if not text.startswith(name+': ') or '\n' in text or '\r' in text or '\0' in text:
                raise ValueError('NetBSD native device observation omits its sole requested identity')
            devices[kind].append({'device': name, 'observation': text})
        if device_units(kind) != units:
            raise ValueError('NetBSD storage device nodes changed during observation')
    modules = parse_modules(query('modules', ['/sbin/modstat']))
    for name, expected in hashes.items():
        administrator_file(name, expected)
    return {'schema': 1, 'valid': True, 'mounts': mounts, 'disks': sorted(disks),
            'modules': modules, 'vnodes': devices['vnd'], 'cgd': devices['cgd']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sudo', required=True)
    parser.add_argument('--journal', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if any(path.exists() or path.is_symlink() for path in (args.journal, args.output)):
        parser.error('NetBSD storage journal and output must be new paths')
    try:
        result, code = observe(args.sudo, args.journal), 0
    except NativeProbeTimeout as error:
        result, code = {'schema': 1, 'valid': False, 'timed_out': True, 'retained': error.activity,
                        'error': 'native NetBSD storage child exceeded its observation deadline'}, 124
    except (OSError, ValueError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
