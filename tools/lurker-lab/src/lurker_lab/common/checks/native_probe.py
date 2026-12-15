"""Journal a native inspection child without terminating it at the deadline."""


class NativeProbeTimeout(RuntimeError):
    def __init__(self, activity):
        super().__init__('native inspection exceeded its observation deadline')
        self.activity = activity


_probe_children = []


def native_query(journal, label, argv, timeout=600, limit=8 * 1024**3, *, on_start=None, pass_fds=()):
    # Keep this function self-contained for the fixed OS-Python administrator
    # program. The caller validates its owner, tool paths and fixed arguments.
    import hashlib
    from datetime import datetime, timedelta, timezone
    import json
    import os
    from pathlib import Path
    import re
    import subprocess
    import time

    if (not isinstance(label, str) or re.fullmatch('[a-z0-9][a-z0-9-]{0,95}', label) is None
            or not isinstance(argv, list) or not argv or not all(isinstance(value, str) and '\x00' not in value for value in argv)
            or not Path(argv[0]).is_absolute() or type(timeout) is not int or not 1 <= timeout <= 7200
            or type(limit) is not int or not 1 <= limit <= 8 * 1024**3
            or (on_start is not None and not callable(on_start))
            or not isinstance(pass_fds, tuple) or any(type(fd) is not int or fd < 3 for fd in pass_fds)):
        raise ValueError('native inspection has an invalid label, command or observation limit')
    root = Path(journal) / label
    root.mkdir(mode=0o700)

    def save(name, value):
        with (root / name).open('xb') as stream:
            stream.write((json.dumps(value, sort_keys=True, allow_nan=False) + '\n').encode())
            stream.flush()
            os.fsync(stream.fileno())
        descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    environment = {'HOME': str(root.resolve()), 'TMPDIR': str(root.resolve()),
                   'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'}
    started, beginning = datetime.now(timezone.utc), time.monotonic()
    save('intent.json', {'schema': 1, 'argv': argv, 'timeout_seconds': timeout, 'limit_bytes': limit,
                         'started': started.isoformat(), 'deadline': (started + timedelta(seconds=timeout)).isoformat()})
    with (root / 'stdout').open('xb') as stdout, (root / 'stderr').open('xb') as stderr:
        process = subprocess.Popen(argv, cwd=root, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                   env=environment, start_new_session=True, close_fds=True, pass_fds=pass_fds)
        activity = {'pid': process.pid, 'signature': None, 'signature_tz': 'UTC', 'argv': argv}
        notified=False
        def notify():
            nonlocal notified
            if on_start is not None:
                notified=True
                on_start(process,{name:activity[name] for name in ('pid','signature','signature_tz')})
        try:
            save('pid.json', {'pid': process.pid})
            if process.poll() is None:
                observed = subprocess.run(['/bin/ps', '-p', str(process.pid), '-o', 'lstart='],
                                          stdin=subprocess.DEVNULL, capture_output=True, text=True, env=environment)
                signature = observed.stdout.strip()
                if observed.returncode == 0 and signature:
                    activity['signature'] = signature
                elif process.poll() is None:
                    raise ValueError('native inspection child has no readable process identity')
            save('process.json', activity)
            # Give the owner the actual original handle after publication.
            # Do not share mutable evidence or argv.
            notify()
        except BaseException:
            # A failed birth observation is not process termination. Still
            # deliver the actual handle, with an explicitly unknown signature.
            if not notified:
                try:notify()
                except BaseException:pass  # Preserve the original publication error.
            # The parent observer can retain this PID and journal. Do not kill
            # or orphan it solely because identity publication failed.
            try:
                process.wait(timeout=max(0, timeout - (time.monotonic() - beginning)))
            except subprocess.TimeoutExpired:
                _probe_children.append(process)
            raise
        try:
            code = process.wait(timeout=max(0, timeout - (time.monotonic() - beginning)))
        except subprocess.TimeoutExpired:
            save('retained.json', activity)
            _probe_children.append(process)
            raise NativeProbeTimeout(activity)
    outputs = {}
    for name in ('stdout', 'stderr'):
        path = root / name
        size = path.stat().st_size
        if size > (limit if name == 'stdout' else 1024**2):
            raise ValueError('native inspection output exceeds its size limit')
        digest = hashlib.sha256()
        with path.open('rb') as stream:
            for block in iter(lambda: stream.read(1024**2), b''):
                digest.update(block)
        outputs[name] = {'path': str(path), 'bytes': size, 'sha256': digest.hexdigest()}
    result = {'schema': 1, 'exit': code, 'process': activity, **outputs}
    save('result.json', result)
    return result
