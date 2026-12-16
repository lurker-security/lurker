"""Require a complete, empty native reference scan before fixture removal."""


def freebsd_fstat_empty(paths, query):
    warning = b'fstat: kinfo_getfile(): No such process\n'
    header = ['USER', 'CMD', 'PID', 'FD', 'MOUNT', 'INUM', 'MODE', 'SZ|DV', 'R/W', 'NAME']
    for attempt in range(1, 4):
        result = query(['/usr/bin/fstat', '-m', *paths])
        stdout, stderr = result.get('stdout'), result.get('stderr')
        if (type(result.get('exit')) is not int or result['exit'] != 0
                or not isinstance(stdout, bytes) or len(stdout) > 32*1024**2
                or not isinstance(stderr, bytes) or len(stderr) > 4096*len(warning)):
            raise ValueError('FreeBSD native process reference inventory is unavailable')
        lines = stdout.decode('utf-8', 'strict').splitlines()
        if not lines or lines[0].split() != header or any(line.strip() for line in lines[1:]):
            raise ValueError('FreeBSD fixture has native references or an unknown process inventory')
        if not stderr:
            return attempt
        # A process can exit between the native process list and file query.
        # Never accept that partial scan. Require a new complete quiet scan.
        if not stderr.splitlines(keepends=True) or any(line != warning for line in stderr.splitlines(keepends=True)):
            raise ValueError('FreeBSD native process reference inventory has an unknown diagnostic')
    raise ValueError('FreeBSD native process reference inventory did not settle')
