"""Observe native BSD descriptors and mapped vnode identities before removal."""


def bsd_active_references(paths, query, system, *, product_wide=True):
    # Keep this function self-contained for the isolated OS-Python program.
    # The caller validates its owner and journals the fixed native commands.
    import os
    from pathlib import Path
    import platform
    import re
    import stat

    if system not in {'NetBSD', 'OpenBSD'} or platform.system() != system:
        raise ValueError(f'{system} process observation requires its native host')
    prefix = '/usr/pkg' if system == 'NetBSD' else '/usr/local'
    map_tool = '/usr/bin/pmap' if system == 'NetBSD' else '/usr/sbin/procmap'
    map_pattern = (r'[a-fA-F0-9]{8,16}-[a-fA-F0-9]{8,16}\s+[r-][w-][x-][ps]\s+[a-fA-F0-9]{8,16}'
                   if system == 'NetBSD' else
                   r'0x[a-fA-F0-9]{1,16}\s+0x[a-fA-F0-9]{1,16}\s+[r-][w-][x-][S-][I-][ps]\s+[a-fA-F0-9]{8,16}')
    map_pattern += r'\s+([a-fA-F0-9]{1,16}):([a-fA-F0-9]{1,16})\s+([0-9]+)(?:\s+.*)?'
    header = (['USER', 'CMD', 'PID', 'FD', 'MOUNT', 'INUM', 'MODE', 'SZ|DV', 'R/W', 'NAME']
              if system == 'NetBSD' else ['USER', 'CMD', 'PID', 'FD', 'MOUNT', 'INUM', 'MODE', 'R/W', 'SZ|DV', 'NAME'])
    existing, identities, busy, probes = {}, set(), set(), 0
    for value in sorted(set(paths)):
        path = Path(value)
        if not path.is_absolute() or '..' in path.parts or any(char.isspace() for char in str(path)) or len(os.fsencode(path)) + 1 > 32768:
            raise ValueError(f'{system} reference path is ambiguous or exceeds its argument bound')
        if not os.path.lexists(path):
            continue
        info = path.stat()
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise ValueError(f'{system} reference path is not a regular payload file or directory')
        existing[str(path)] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        identities.add((os.major(info.st_dev), os.minor(info.st_dev), info.st_ino))
    if len(existing) > 250000:
        raise ValueError(f'{system} reference inventory exceeds its path bound')

    def snapshot(pid=None):
        argv = ['/bin/ps', '-ax'] if pid is None else ['/bin/ps', '-p', str(pid)]
        result = query([*argv, '-o', 'pid=', '-o', 'stat=', '-o', 'lstart=', '-o', 'comm='])
        if pid is not None and result == {'exit': 1, 'stdout': '', 'stderr': ''}:
            return {}
        if result['exit'] != 0 or result['stderr'] or (system == 'OpenBSD' and not result['stdout']):
            raise ValueError(f'{system} native process inventory is unavailable')
        observed = {}
        for line in result['stdout'].splitlines():
            row = line.split(maxsplit=7)
            if len(row) < 2 or not row[0].isdigit() or not re.fullmatch(r'[A-Z][A-Za-z+<>0-9/-]*', row[1]):
                raise ValueError(f'{system} native process identity has an unknown format')
            number = int(row[0])
            if number in observed or (pid is not None and number != pid):
                raise ValueError(f'{system} native process inventory repeats or changes its requested PID')
            state = row[1]
            if system == 'OpenBSD' and state == 'Z' and len(row) == 4 and row[2] == '-':
                # An exited OpenBSD process can have no start time.
                observed[number] = {'signature': None, 'state': state, 'command': row[3]}
            elif (system == 'NetBSD' and (state.startswith('Z') or 'E' in state[1:] or state == 'R')
                    and len(row) >= 4 and row[2] == '-'
                    and row[3].startswith('(') and row[-1].endswith(')')):
                # NetBSD can also show R just before exit. Without a start time
                # the PID must disappear or become a zombie in the checks below.
                observed[number] = {'signature': None, 'state': state, 'command': ' '.join(row[3:])}
            elif system == 'NetBSD' and row[2:] == ['-', '/bin/ps']:
                # The snapshot can catch its own ps before its start time is
                # published. The PID still needs the native terminal recheck.
                observed[number] = {'signature': None, 'state': state, 'command': row[3]}
            elif len(row) == 8:
                observed[number] = {'signature': ' '.join(row[2:7]), 'state': state, 'command': row[7]}
            else:
                raise ValueError(f'{system} native process identity has an unknown format')
        return observed

    def check_identity(process, current):
        if (current is None or current['state'].startswith('Z') or process['signature'] is None
                or current['signature'] != process['signature']
                or (system == 'OpenBSD' and current['command'] != process['command'])):
            raise ValueError(f'{system} native process identity changed during mapped-file observation')

    def inspect_map(pid, process):
        result = query([map_tool, '-l', '-v', str(pid)]) if process['signature'] is not None else None
        current = snapshot(pid).get(pid)
        if current is not None and current['signature'] is None and not current['state'].startswith('Z'):
            current = snapshot(pid).get(pid)
        if current is None or current['state'].startswith('Z'):
            return 'retired'
        check_identity(process, current)
        # OpenBSD procmap's _KDEREF can lose a kernel address during a read.
        # Require the exact libkvm diagnostic, including the repeated address.
        retry = (system == 'OpenBSD' and result['exit'] == 1 and re.fullmatch(
            r'procmap: invalid address \(([0-9a-f]{1,16})\) == -1 vs\. [1-9][0-9]* @ \1\n',
            result['stderr']) is not None)
        if not retry and (result['exit'] != 0 or result['stderr'] or not result['stdout'].strip()):
            raise ValueError(f'{system} mapped-file inventory is unavailable for a live process')
        for line in result['stdout'].splitlines():
            match = re.fullmatch(map_pattern, line)
            if match is None:
                raise ValueError(f'{system} native memory map has an unknown vnode format')
            identity = (int(match[1], 16), int(match[2], 16), int(match[3]))
            if identity[2] > 0 and identity in identities:
                busy.add(pid)
        return 'retry' if retry else 'mapped'

    # Share one restart across all PIDs. Keep the original file identities and
    # every positive reference, including any rows from a partial procmap.
    products = {'lurker', 'lurker-helper', 'lurker-desktop'}
    failed_probe = None
    for attempt in range(2):
        observed = snapshot()
        if not observed or len(observed) > 100000:
            raise ValueError(f'{system} native process inventory is empty or exceeds its bound')
        if failed_probe is not None:
            retry_pid, original = failed_probe
            check_identity(original, observed.get(retry_pid))
        mapped, retired = 0, 0
        for pid, process in sorted(observed.items()):
            if pid == 0 or process['state'].startswith('Z'):
                continue
            if product_wide and (Path(process['command']).name in products
                                 or process['command'].startswith(prefix+'/libexec/lurker/')):
                busy.add(pid)
            status = inspect_map(pid, process)
            if status == 'retry':
                if attempt:
                    raise ValueError('OpenBSD mapped-file inventory is unavailable after a procmap retry')
                failed_probe = (pid, process)
                break
            if status == 'retired':
                retired += 1
            else:
                mapped += 1
        else:
            break

    pending, length = [], 0

    def inspect(batch):
        nonlocal probes
        # These BSD fstat tools do not provide mmap-only ownership. The native
        # map tool above observes mappings after every descriptor is closed;
        # fstat's native vnode filter adds open descriptors, text and cwd users.
        result = query(['/usr/bin/fstat', *batch])
        probes += 1
        lines = result['stdout'].splitlines()
        if (result['exit'] != 0 or result['stderr'] or not lines
                or lines[0].split() != header):
            raise ValueError(f'{system} native open-file inventory has an unknown format')
        for line in lines[1:]:
            row = line.split()
            if len(row) < 9 or not row[2].isdigit() or int(row[2]) <= 0:
                raise ValueError(f'{system} native open-file owner cannot be identified')
            busy.add(int(row[2]))

    for value in existing:
        size = len(os.fsencode(value)) + 1
        if pending and length + size > 32768:
            inspect(pending)
            pending, length = [], 0
        pending.append(value)
        length += size
    if pending:
        inspect(pending)
    for value, expected in existing.items():
        info = Path(value).stat()
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != expected:
            raise ValueError(f'{system} payload identity changed during native process observation')
    return {'schema': 1, 'processes': sorted(busy), 'observed_processes': len(observed),
            'mapped_processes': mapped, 'retired_processes': retired, 'file_probes': probes}
