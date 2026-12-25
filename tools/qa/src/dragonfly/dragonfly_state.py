"""Observe DragonFly mounts, disks, vnode leases and device mapper state."""

import argparse
from pathlib import Path
import platform
import re
import subprocess

from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.suites.bsd.bsd_processes import active_references
from lurker_lab.suites.freebsd.freebsd_state import parse_mounts
from lurker_lab.common.commands import native_command


def parse_disks(content):
    names = content.split()
    # kern.disks also includes active providers as mapper/<native name>.
    pattern = r'(?:[A-Za-z][A-Za-z0-9]*|mapper/[A-Za-z0-9][A-Za-z0-9_.+-]{0,127})'
    if not names or len(names) > 65536 or len(set(names)) != len(names) or any(re.fullmatch(pattern, name) is None for name in names):
        raise ValueError('native DragonFly disk inventory is empty or ambiguous')
    return sorted(names)


def parse_modules(content):
    lines = content.splitlines()
    if not lines or lines[0].split() != ['Id', 'Refs', 'Address', 'Size', 'Name']:
        raise ValueError('native DragonFly kernel module table is malformed')
    result, seen = [], set()
    for line in lines[1:]:
        if line.strip() in {'Contains modules:', 'Id Name'} or not line.strip():
            continue
        module = re.fullmatch(r'\s*([0-9]+)\s+([A-Za-z0-9_./-]+)\s*', line)
        image = re.fullmatch(r'\s*([0-9]+)\s+[0-9]+\s+0x[a-fA-F0-9]+\s+[a-fA-F0-9]+\s+([A-Za-z0-9_.-]+)(?:\s+\(/[^\r\n]+\))?\s*', line)
        match = module or image
        if match is None:
            raise ValueError('native DragonFly module inventory contains an unrecognized row')
        key = ('module' if module else 'image', int(match[1]))
        if key in seen:
            raise ValueError('native DragonFly module inventory repeats an identity')
        seen.add(key)
        result.append({'kind': key[0], 'id': key[1], 'name': match[2]})
    if not any(record['kind'] == 'image' and record['name'] == 'kernel' for record in result):
        raise ValueError('native DragonFly module inventory lacks its kernel')
    return sorted(result, key=lambda row: (row['kind'], row['id']))


def mapper_state(control, modules, observation):
    if control:
        if observation['exit'] != 0 or observation['stderr'] or not observation['stdout'].strip():
            raise ValueError('native DragonFly mapper inventory is unreadable')
        # dmsetup ls exposes names and device numbers. Never read dmsetup table:
        # that command can expose encryption keys.
        return {'available': True, 'listing': observation['stdout'].strip()}
    if any(row['name'] in {'dm', 'dm_mod', 'device-mapper', 'dm.ko'} for row in modules):
        raise ValueError('loaded native mapper has no observable control device')
    if (observation['exit'] != 1 or observation['stdout'] != 'stat failed\n'
            or observation['stderr'] != '/dev/mapper/control: open failed: No such file or directory\nFailure to communicate with kernel device-mapper driver.\nCommand failed\n'):
        raise ValueError('native absent mapper did not produce its exact missing-control observation')
    return {'available': False, 'listing': None}


def observe(sudo, journal, *, references=None):
    if platform.system() != 'DragonFly' or not Path(sudo).is_absolute():
        raise ValueError('this storage observer requires native DragonFly and its resolved sudo')
    journal = Path(journal)
    journal.mkdir(mode=0o700)
    environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'}

    def query(label, argv, *, allow_error=False):
        try:
            native_command(journal, label, argv, journal, environment, capture=True)
        except subprocess.CalledProcessError:
            if not allow_error:
                raise
        record = read_json(journal / label / 'result.json')
        limit = 8 * 1024**2 if references else 1024**2
        if record['log_bytes'] > limit or record['stderr_bytes'] > 1024**2:
            raise ValueError('native DragonFly storage observation exceeds its limit')
        result = {'exit': record['exit'], 'stdout': (journal / label / 'native.log').read_text(),
                  'stderr': (journal / label / 'stderr.log').read_text()}
        if result['stderr'] and not allow_error:
            raise ValueError('native DragonFly storage observation has a diagnostic')
        return result

    if references:
        def inspect(argv):
            return query(Path(argv[0]).name, [sudo, '-n', '--', *argv])
        return dict(active_references(references, inspect, product_wide=False), valid=True)

    # DragonFly reads fstab while formatting this inventory. A stock fstab can be root-only.
    mounts = parse_mounts(query('mounts', [sudo, '-n', '/sbin/mount', '-p'])['stdout'])
    disks = parse_disks(query('disks', ['/sbin/sysctl', '-n', 'kern.disks'])['stdout'])
    modules = parse_modules(query('modules', ['/sbin/kldstat', '-v'])['stdout'])
    # Enumerate every vnode node. Bulk vnconfig -l can stop at a missing unit.
    nodes = sorted(path.name for path in Path('/dev').iterdir() if re.fullmatch(r'vn[0-9]+', path.name))
    if len(nodes) > 4096 or not set(name for name in disks if re.fullmatch(r'vn[0-9]+', name)) <= set(nodes):
        raise ValueError('native DragonFly vnode inventory omits a kernel device')
    vnodes = []
    for name in nodes:
        observed = query('vnode-' + name, [sudo, '-n', '/usr/sbin/vnconfig', '-l', name])
        text = observed['stdout'].strip()
        if not text.startswith(name + ': ') or '\n' in text or '\x00' in text:
            raise ValueError('native DragonFly vnode response lacks its sole device identity')
        vnodes.append({'device': name, 'observation': text})
    control = Path('/dev/mapper/control').exists()
    mapper = mapper_state(control, modules, query('mapper', [sudo, '-n', '/sbin/dmsetup', 'ls'], allow_error=True))
    return {'schema': 1, 'valid': True, 'mounts': mounts, 'disks': disks, 'modules': modules, 'vnodes': vnodes, 'mapper': mapper}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sudo', required=True)
    parser.add_argument('--journal', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--references', nargs=2, metavar=('SOURCE', 'MOUNTPOINT'))
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink() or args.journal.exists() or args.journal.is_symlink():
        parser.error('native storage journal and output must be new paths')
    try:
        result, code = observe(args.sudo, args.journal, references=args.references), 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
