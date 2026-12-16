"""Observe live Linux executable, mapped-file and descriptor references."""


def active_references(files, proc='/proc'):
    # Embedded in the fixed administrator program. Never report map contents or
    # descriptor names: they can include private test data.
    import os
    from pathlib import Path, PurePosixPath
    import re

    if (not isinstance(files, list) or not files or len(files) > 250000
            or any(not isinstance(name, str) or not PurePosixPath(name).is_absolute()
                   or str(PurePosixPath(name)) != name or '..' in PurePosixPath(name).parts
                   or any(ord(char) < 32 for char in name) for name in files)):
        raise ValueError('Linux process inspection requires a bounded inventory of complete paths')
    expected = set(files)
    root = Path(proc)
    entries = sorted((entry for entry in root.iterdir() if entry.name.isdigit()), key=lambda entry: int(entry.name))
    if not entries or len(entries) > 100000:
        raise ValueError('native Linux process inventory is absent or oversized')
    observed, probes, processes = 0, 0, set()

    def start_identity(entry):
        text = (entry/'stat').read_text()
        end = text.rfind(')')
        values = text[end + 1:].split()
        if end < 0 or len(values) < 20 or not values[19].isdigit() or text.split(' ', 1)[0] != entry.name:
            raise ValueError('native Linux process start identity is malformed')
        return values[19]

    def matches(target):
        target = target.removesuffix(' (deleted)')
        return target in expected or target.startswith('/usr/lib/lurker/')

    for entry in entries:
        try:
            before = start_identity(entry)
            busy = False
            try:
                busy = matches(os.readlink(entry/'exe'))
            except FileNotFoundError:
                # Kernel threads have no executable, but still inspect maps and
                # descriptors rather than treating this as a complete process.
                pass
            maps = (entry/'maps').read_text()
            if len(maps.encode()) > 64 * 1024**2:
                raise ValueError('native Linux process maps exceed their observation limit')
            for line in maps.splitlines():
                parts = line.split(None, 5)
                if len(parts) < 5 or re.fullmatch(r'[a-f0-9]+-[a-f0-9]+', parts[0]) is None or not parts[4].isdigit():
                    raise ValueError('native Linux process map row is malformed')
                if len(parts) == 6 and matches(parts[5]):
                    busy = True
            for descriptor in (entry/'fd').iterdir():
                probes += 1
                if probes > 1000000 or not descriptor.name.isdigit():
                    raise ValueError('native Linux descriptor inventory is malformed or oversized')
                try:
                    busy = matches(os.readlink(descriptor)) or busy
                except FileNotFoundError:
                    continue
            if before != start_identity(entry):
                raise ValueError('native Linux process identity changed during inspection')
            observed += 1
            if busy:
                processes.add(int(entry.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
    if not observed:
        raise ValueError('native Linux process inventory has no readable process')
    return {'processes': sorted(processes), 'processes_observed': observed, 'file_probes': probes}
