"""Observe process roots as well as runtime files before isolated-root removal."""

from .bsd_processes import active_references as bsd_file_references
from .bsd_vnodes import bsd_active_references as other_bsd_file_references
from .linux_processes import active_references as linux_file_references


def linux_root_users(root, proc='/proc'):
    import os
    from pathlib import Path

    expected = Path(root).stat()
    inventory = Path(proc)
    entries = [entry for entry in inventory.iterdir() if entry.name.isdigit()]
    if not entries or len(entries) > 100000:
        raise ValueError('isolated root process inventory is absent or oversized')
    users, observed = [], 0
    def birth(entry):
        raw = (entry / 'stat').read_text()
        end = raw.rfind(')')
        fields = raw[end + 1:].split()
        if end < 0 or len(fields) < 20 or not fields[19].isdigit() or raw.split(' ', 1)[0] != entry.name:
            raise ValueError('isolated root process birth is malformed')
        return fields[19]
    for entry in entries:
        try:
            original = birth(entry)
            try:
                identity = (entry / 'root').stat()
            except FileNotFoundError:
                # Kernel threads and a process that exits have no root link.
                continue
            if birth(entry) != original:
                raise ValueError('isolated root process changed during observation')
            observed += 1
            if (identity.st_dev, identity.st_ino) == (expected.st_dev, expected.st_ino):
                users.append(int(entry.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
    current = Path(root).stat()
    if not observed or (current.st_dev, current.st_ino) != (expected.st_dev, expected.st_ino):
        raise ValueError('isolated root identity or complete native process observation is unavailable')
    return {'processes': sorted(users), 'observed_processes': observed}


def root_references(root, paths, query, system):
    import os
    from pathlib import Path
    import platform

    if system not in {'Linux', 'FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD'} or platform.system() != system:
        raise ValueError('isolated root reference observation requires its native VM system')
    root = Path(root)
    original = root.stat()
    if not root.is_absolute() or not isinstance(paths, list) or str(root) not in paths:
        raise ValueError('isolated root reference inventory omits its root directory')
    if system == 'Linux':
        roots = linux_root_users(root)
        files = linux_file_references(paths)
    else:
        # Every descendant inherits its process root, including a process that
        # closes all ordinary files. Native fstat's vnode filter includes this
        # root reference. File/map observation below also checks outside users.
        result = query(['/usr/bin/fstat', str(root)])
        lines = result['stdout'].splitlines()
        if (result['exit'] != 0 or result['stderr'] or not lines
                or lines[0].split()[:4] != ['USER', 'CMD', 'PID', 'FD'] or lines[0].split()[-1] != 'NAME'):
            raise ValueError('isolated root native vnode inventory is unavailable')
        users = set()
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 9 or not fields[2].isdigit() or int(fields[2]) <= 0:
                raise ValueError('isolated root native vnode owner is malformed')
            users.add(int(fields[2]))
        roots = {'processes': sorted(users), 'observed_rows': len(lines) - 1}
        files = (bsd_file_references(paths, query) if system in {'FreeBSD', 'DragonFly'}
                 else other_bsd_file_references(paths, query, system))
    current = root.stat()
    if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
        raise ValueError('isolated root changed during native reference observation')
    return {'schema': 1, 'root': {'device': current.st_dev, 'inode': current.st_ino},
            'processes': sorted(set(roots['processes']) | set(files['processes'])),
            'root_users': roots, 'file_users': files}
