"""Private, minimal native devfs mounts for FreeBSD and DragonFly file roots."""

from .isolation_authority import root_path
from .isolation_devices import FILE_DEVICE_MODES, native_file_devices
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.checks.native_probe import native_query


# DragonFly reports at most 79 bytes of the complete mountpoint.
ROOT_BASE = '/srv/build/lurker/protected/lab/e11'
PREVIOUS_ROOT_BASE = '/srv/build/lurker/protected/lab/file-roots'


def device_query(journal, argv):
    from pathlib import Path
    argv = [str(root_path(Path(argv[0]).resolve(strict=True))), *argv[1:]]
    number = len(list(journal.glob('device-probe-*')))
    if number >= 256:
        raise ValueError('private devfs native observation exceeds its bound')
    result = native_query(journal, 'device-probe-' + str(number), argv, timeout=60, limit=8*1024*1024)
    value = {'exit': result['exit'], 'stdout': Path(result['stdout']['path']).read_text(),
             'stderr': Path(result['stderr']['path']).read_text()}
    if value['exit'] != 0 or value['stderr']:
        raise ValueError('private devfs native operation did not complete')
    return value['stdout']


def device_mounts(journal):
    return parse_device_mounts(device_query(journal, ['/sbin/mount', '-p']))


def parse_device_mounts(output):
    records = []
    for line in output.splitlines():
        row = line.split()
        if (len(row) != 6 or not row[1].startswith('/')
                or any(not value.isdigit() or int(value) > 2**31-1 for value in row[4:])):
            raise ValueError('native device mount inventory has an unknown format')
        records.append({'source': row[0], 'target': row[1], 'type': row[2], 'options': row[3]})
    if not records or len(records) > 4096 or len({record['target'] for record in records}) != len(records):
        raise ValueError('native device mount inventory is empty, repeated or oversized')
    return records


def device_rulesets(journal):
    import re
    raw = device_query(journal, ['/sbin/devfs', 'rule', 'showsets'])
    values = raw.splitlines()
    if any(re.fullmatch('[0-9]+', value) is None or not 1 <= int(value) <= 65535 for value in values):
        raise ValueError('native devfs ruleset inventory is malformed')
    result = [int(value) for value in values]
    if len(result) != len(set(result)):
        raise ValueError('native devfs ruleset inventory repeats a number')
    return sorted(result)


def devfs_view(root, lease):
    import os
    from pathlib import Path
    import stat

    path = Path(root) / 'dev'
    info = path.lstat()
    identity = {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode, 'uid': info.st_uid, 'gid': info.st_gid}
    if identity != {key: lease['mounted'][key] for key in identity} or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('private devfs root differs from its original mount identity')
    freebsd = lease['system'] == 'FreeBSD'
    expected_names = {name[5:] for name in FILE_DEVICE_MODES}
    if freebsd:
        expected_names.remove('tty')
        expected_names.add('ctty')
    else:
        expected_names.add('devfs')
    present = set(os.listdir(path))
    if (present - {'pts'} if freebsd else present) != expected_names:
        raise ValueError('private devfs exposes an unexpected device or directory')
    nodes = []
    for source in lease['sources']:
        name = 'ctty' if freebsd and source['path'] == '/dev/tty' else source['path'][5:]
        target = path / name
        original = target.lstat()
        link = None
        if stat.S_ISLNK(original.st_mode):
            link = os.readlink(target)
            if name not in {'random', 'urandom'} or link not in {'random', 'urandom'} or link == name:
                raise ValueError('private devfs has an unauthorized alias')
            target = path / link
            if original.st_uid != 0 or original.st_gid != 0 or original.st_nlink != 1 or original.st_dev != info.st_dev:
                raise ValueError('private devfs alias has an unsafe owner or identity')
        current = target.lstat()
        if (not stat.S_ISCHR(current.st_mode) or current.st_rdev != source['rdev']
                or current.st_uid != 0 or current.st_gid != 0 or current.st_mode & 0o6000
                or stat.S_IMODE(current.st_mode) != FILE_DEVICE_MODES[source['path']]
                or current.st_dev != info.st_dev or current.st_nlink != 1):
            raise ValueError('private devfs node differs from its fixed native selection')
        nodes.append({'path': source['path'], 'device': original.st_dev, 'inode': original.st_ino,
                      'mode': original.st_mode, 'uid': original.st_uid, 'gid': original.st_gid,
                      'links': original.st_nlink, 'rdev': current.st_rdev, 'alias': link, 'source': source})
    extra = {}
    if freebsd:
        provider = path / 'pts'
        names = []
        if 'pts' in present:
            directory = provider.lstat()
            if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_gid != 0
                    or directory.st_dev != info.st_dev or directory.st_mode & 0o022):
                raise ValueError('private devfs terminal provider has an unsafe identity')
            names = os.listdir(provider)
        if len(names) > 4096 or any(not name.isdigit() for name in names):
            raise ValueError('private devfs terminal provider has an unexpected entry')
        for name in names:
            try:
                terminal = (provider/name).lstat()
                native = (Path('/dev/pts')/name).lstat()
            except FileNotFoundError:
                continue
            if (not stat.S_ISCHR(terminal.st_mode) or stat.S_IMODE(terminal.st_mode) & ~0o620
                    or (terminal.st_rdev, terminal.st_uid, terminal.st_gid, terminal.st_mode) !=
                       (native.st_rdev, native.st_uid, native.st_gid, native.st_mode)):
                raise ValueError('private devfs terminal node differs from its native permission or identity')
        # Native PTY allocation creates and retires these entries. Seal their
        # provider policy, not a transient node count or directory link count.
        extra['terminal_provider'] = {'path': '/dev/pts', 'policy': 'native-terminal-permissions'}
    else:
        control = (path/'devfs').lstat()
        native = Path('/dev/devfs').lstat()
        if (not stat.S_ISCHR(control.st_mode) or stat.S_IMODE(control.st_mode) != 0o600
                or control.st_uid != 0 or control.st_gid != 0 or control.st_rdev != native.st_rdev
                or control.st_dev != info.st_dev or control.st_nlink != 1
                or not stat.S_ISCHR(native.st_mode) or native.st_uid != 0 or native.st_gid != 0
                or stat.S_IMODE(native.st_mode) != 0o600):
            raise ValueError('private DragonFly device control is not restricted to root')
        extra['administrator_control'] = {'device': control.st_dev, 'inode': control.st_ino,
                                         'mode': control.st_mode, 'uid': 0, 'gid': 0, 'rdev': control.st_rdev}
    return {'path': '/dev', **identity, 'nodes': nodes, **extra}


def inspect_devfs_lease(journal, root, lease):
    import platform

    if lease['system'] != platform.system() or lease['system'] not in {'FreeBSD', 'DragonFly'}:
        raise ValueError('private devfs lease differs from its native system')
    name = str(root / 'dev')
    if lease['system'] == 'DragonFly' and str(journal.parent) == PREVIOUS_ROOT_BASE:
        name = name[:79]
    matches = [record for record in device_mounts(journal)
               if record['target'] == name or record['target'].startswith(str(root)+'/')]
    if matches != [lease['mount']]:
        raise ValueError('private devfs mount differs from its original native record')
    if lease['system'] == 'FreeBSD':
        rules = device_query(journal, ['/sbin/devfs', '-m', str(root / 'dev'), 'rule', 'show'])
        if rules != lease['rules']:
            raise ValueError('private devfs active rules differ from their original selection')
    else:
        path = root_path(journal / 'device-rules.conf')
        if path.read_text() != lease['rules']:
            raise ValueError('private DragonFly device rules changed')
    info = (root/'dev').lstat()
    identity = {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode, 'uid': info.st_uid, 'gid': info.st_gid}
    if identity != {key: lease['mounted'][key] for key in identity}:
        raise ValueError('private devfs differs from its original mounted inode')


def inspect_file_devfs(journal, root, lease):
    inspect_devfs_lease(journal, root, lease)
    observed = devfs_view(root, lease)
    if observed != lease['view']:
        raise ValueError('private devfs view differs from its original sealed nodes')
    return observed


def prepare_file_devfs(journal, root):
    import os
    from pathlib import Path
    import platform
    import re

    system = platform.system()
    if system not in {'FreeBSD', 'DragonFly'} or os.geteuid() != 0:
        raise ValueError('private devfs requires the native BSD administrator')
    journal, root = root_path(journal, True), root_path(root, True)
    if (journal.parent != Path(ROOT_BASE) or root != journal / 'root'
            or re.fullmatch('[a-f0-9]{32}', journal.name) is None):
        raise ValueError('private devfs requires its fixed owned transaction root')
    if system == 'DragonFly' and len(os.fsencode(root / 'dev')) > 79:
        raise ValueError('The private devfs path exceeds the DragonFly mount name limit')
    if (journal / 'device.intent.json').exists():
        raise ValueError('private devfs preparation requires original ownership reconciliation')
    sources = native_file_devices()
    for tool in ('/sbin/mount', '/sbin/umount', '/sbin/devfs' if system == 'FreeBSD' else '/sbin/devfsctl'):
        root_path(Path(tool).resolve(strict=True))
    path = root / 'dev'
    path.mkdir(mode=0o755)
    path.chmod(0o755)
    original = path.stat()
    underlying = {'device': original.st_dev, 'inode': original.st_ino}
    before = device_mounts(journal)
    if any(record['target'] == str(path) or record['target'].startswith(str(path) + '/') for record in before):
        raise ValueError('private devfs target already has a native mount')
    lease = {'schema': 1, 'system': system, 'target': str(path), 'sources': sources, 'underlying': underlying}
    if system == 'FreeBSD':
        existing = device_rulesets(journal)
        number = 32768 + int(journal.name[:4], 16) % 32768
        for _ in range(32768):
            if number not in existing:
                break
            number = 32768 + (number - 32767) % 32768
        else:
            raise ValueError('no unused private devfs ruleset is available')
        lease.update(ruleset=number, rulesets_before=existing)
    save_record(journal / 'device.intent.json', lease)
    if system == 'FreeBSD':
        selected = str(lease['ruleset'])
        device_query(journal, ['/sbin/devfs', 'rule', '-s', selected, 'add', '100', 'hide'])
        for number, (name, mode) in enumerate(FILE_DEVICE_MODES.items(), 101):
            node = 'ctty' if name == '/dev/tty' else name[5:]
            device_query(journal, ['/sbin/devfs', 'rule', '-s', selected, 'add', str(number), 'path', node,
                                   'unhide', 'user', '0', 'group', '0', 'mode', format(mode, 'o')])
        for number, node in ((105, 'pts'), (106, 'pts/*')):
            device_query(journal, ['/sbin/devfs', 'rule', '-s', selected, 'add', str(number), 'path', node, 'unhide'])
        device_query(journal, ['/sbin/mount', '-t', 'devfs', '-o', 'ruleset='+selected, 'devfs', str(path)])
        device_query(journal, ['/sbin/devfs', '-m', str(path), 'rule', 'applyset'])
        lease['rules'] = device_query(journal, ['/sbin/devfs', '-m', str(path), 'rule', 'show'])
    else:
        rules = 'hide *\n'
        for name, mode in FILE_DEVICE_MODES.items():
            rules += 'show ' + name[5:] + '\nperm ' + name[5:] + ' root:wheel ' + format(mode, '04o') + '\n'
        rule_path = journal / 'device-rules.conf'
        with rule_path.open('x') as output:
            output.write(rules)
            output.flush()
            os.fsync(output.fileno())
        lease['rules'] = rules
        device_query(journal, ['/sbin/mount', '-t', 'devfs', 'devfs', str(path)])
        device_query(journal, ['/sbin/devfsctl', '-a', '-f', str(rule_path), '-m', str(path)])
    matches = [record for record in device_mounts(journal) if record['target'] == str(path)]
    if len(matches) != 1 or matches[0]['type'] != 'devfs' or matches[0]['source'] != 'devfs':
        raise ValueError('native device mount did not publish the requested private devfs')
    mounted = path.stat()
    lease.update(mount=matches[0], mounted={
        'device': mounted.st_dev, 'inode': mounted.st_ino, 'mode': mounted.st_mode,
        'uid': mounted.st_uid, 'gid': mounted.st_gid})
    if mounted.st_dev == original.st_dev:
        raise ValueError('native devfs did not produce a separate filesystem identity')
    save_record(journal / 'device-mounted.json', lease)
    lease['view'] = devfs_view(root, lease)
    if native_file_devices() != sources:
        raise ValueError('private devfs changed its native host device sources')
    save_record(journal / 'device-prepared.json', lease)
    return lease


def retire_file_devfs(journal, root, lease, unprepared=False):
    import os

    if unprepared:
        inspect_devfs_lease(journal, root, lease)
    else:
        inspect_file_devfs(journal, root, lease)
    save_record(journal / 'device-retire.intent.json', lease)
    device_query(journal, ['/sbin/umount', str(root / 'dev')])
    if any(record['target'] == lease['mount']['target'] or record['target'].startswith(str(root / 'dev')+'/')
           for record in device_mounts(journal)):
        raise ValueError('private devfs still has a native mount after normal unmount')
    underlying = (root / 'dev').stat()
    if ({'device': underlying.st_dev, 'inode': underlying.st_ino} != lease['underlying']
            or os.listdir(root / 'dev')):
        raise ValueError('private devfs underlying directory changed')
    if lease['system'] == 'FreeBSD':
        number = str(lease['ruleset'])
        if device_query(journal, ['/sbin/devfs', 'rule', '-s', number, 'show']) != lease['rules']:
            raise ValueError('private devfs ruleset changed before its retirement')
        # Do not delete a ruleset that another native mount now uses.
        for mount in device_mounts(journal):
            if mount['type'] == 'devfs' and device_query(journal, ['/sbin/devfs', '-m', mount['target'], 'rule', 'show']) == lease['rules']:
                raise ValueError('another native devfs mount references the owned rules')
        device_query(journal, ['/sbin/devfs', 'rule', '-s', number, 'delset'])
        if device_rulesets(journal) != lease['rulesets_before']:
            raise ValueError('native devfs ruleset inventory differs after owned retirement')
    if native_file_devices() != lease['sources']:
        raise ValueError('native host devices changed during private devfs retirement')
    save_record(journal / 'device-retired.json', {'schema': 1, 'target': lease['target'], 'mount_absent': True})


def expose_private_terminal(journal, root, lease, descriptor, uid, gid):
    import os
    import re
    import stat

    if lease['system'] != 'FreeBSD':
        return None
    inspect_devfs_lease(journal, root, lease)
    name = os.ttyname(descriptor)
    original = os.fstat(descriptor)
    if (re.fullmatch('/dev/pts/[0-9]+', name) is None or not stat.S_ISCHR(original.st_mode)
            or original.st_uid != uid or original.st_gid != gid or stat.S_IMODE(original.st_mode) != 0o600):
        raise ValueError('private FreeBSD terminal differs from its allocated descriptor')
    path = root / name.lstrip('/')
    result = {'schema': 1, 'name': name, 'rdev': original.st_rdev, 'uid': uid, 'gid': gid}
    save_record(journal / 'terminal-device.intent.json', result)
    device_query(journal, ['/sbin/devfs', 'rule', '-s', str(lease['ruleset']), 'add', '200', 'path', name[5:],
                           'unhide', 'user', str(uid), 'group', str(gid), 'mode', '600'])
    device_query(journal, ['/sbin/devfs', '-m', str(root/'dev'), 'rule', 'applyset'])
    current = path.lstat()
    if (not stat.S_ISCHR(current.st_mode) or current.st_rdev != original.st_rdev
            or current.st_uid != uid or current.st_gid != gid or stat.S_IMODE(current.st_mode) != 0o600):
        raise ValueError('private FreeBSD terminal did not receive its login-user permissions')
    result['rules'] = device_query(journal, ['/sbin/devfs', '-m', str(root/'dev'), 'rule', 'show'])
    if devfs_view(root, lease) != lease['view']:
        raise ValueError('private FreeBSD terminal changed its fixed device namespace')
    save_record(journal / 'terminal-device.json', result)
    return result


def retire_private_terminal(journal, root, lease, terminal):
    if terminal is None:
        return
    matches = [record for record in device_mounts(journal) if record['target'] == str(root/'dev')]
    if matches != [lease['mount']] or device_query(journal, ['/sbin/devfs', '-m', str(root/'dev'), 'rule', 'show']) != terminal['rules']:
        raise ValueError('private FreeBSD terminal rules changed before retirement')
    device_query(journal, ['/sbin/devfs', 'rule', '-s', str(lease['ruleset']), 'del', '200'])
    device_query(journal, ['/sbin/devfs', '-m', str(root/'dev'), 'rule', 'applyset'])
    inspect_file_devfs(journal, root, lease)
    save_record(journal / 'terminal-device-retired.json', {'schema': 1, 'name': terminal['name'], 'rule_retired': True})
