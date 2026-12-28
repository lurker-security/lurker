"""Select OpenBSD tools and prepare native process maps and Xvfb."""

import inspect
import json
import os
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

from lurker_env.common.dependencies import inputs
from lurker_env.common.downloads import fetch_pinned
from lurker_env.common.openbsd_configuration import OBSERVE, native_python, observe_memory, protected_path
from lurker_env.common.records import atomic_json

from .packages import command


def openssl_path(default):
    """Prefer the newest installed OpenSSL, keeping its native alias on ties."""
    alias = Path(default)
    releases = {}
    for path in (alias, *sorted(alias.parent.glob(alias.name + '[0-9]*'))):
        if path != alias and not path.name.removeprefix(alias.name).isdigit():
            continue
        if not path.is_file() or not os.access(path, os.X_OK):
            continue
        try:
            probe = subprocess.run([path, 'version'], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        version = re.match(r'OpenSSL ([0-9]+(?:\.[0-9]+){2})\b', probe.stdout)
        if probe.returncode == 0 and version:
            releases.setdefault(tuple(map(int, version[1].split('.'))), str(path))
    return releases[max(releases)] if releases else default


def publish_memory(original, updated, identity, check_owner, read_configuration):
    import hashlib
    import os
    import stat
    import tempfile
    from pathlib import Path
    check_owner()
    if read_configuration() != (original, identity):
        raise ValueError('OpenBSD sysctl configuration changed before publication')
    directory = Path('/srv/build/lurker/protected/lab/openbsd-settings')
    if not directory.exists():
        protected_path(directory.parent, True)
        directory.mkdir(mode=0o700)
    protected_path(directory, True)
    backup = directory/('sysctl-'+hashlib.sha256(original).hexdigest()+'.conf')
    if backup.exists():
        if protected_path(backup).read_bytes() != original:
            raise ValueError('OpenBSD sysctl backup differs from its content identity')
    else:
        descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(original)
            output.flush()
            os.fsync(output.fileno())
    descriptor, temporary = tempfile.mkstemp(prefix='.lurker-lab-sysctl-', dir='/etc')
    try:
        with os.fdopen(descriptor, 'wb') as output:
            output.write(updated)
            output.flush()
            if identity:
                os.fchown(output.fileno(), identity[3], identity[4])
            os.fchmod(output.fileno(), stat.S_IMODE(identity[2]) if identity else 0o644)
            os.fsync(output.fileno())
        check_owner()
        if read_configuration() != (original, identity):
            raise ValueError('OpenBSD sysctl configuration changed before replacement')
        os.replace(temporary, '/etc/sysctl.conf')
        parent = os.open('/etc', os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return backup


def configure_memory(action, uid, owner):
    if action not in {'inspect', 'apply'}:
        raise ValueError('invalid OpenBSD memory action')
    return observe_memory(uid, owner, publish_memory if action == 'apply' else None)


SETTINGS = '\n'.join((OBSERVE, inspect.getsource(publish_memory),
                      inspect.getsource(configure_memory), 'import json, sys',
                      'print(json.dumps(configure_memory(sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3]))))'))


def snapshot(identity, owner, action='inspect'):
    result = command([identity.sudo, '-n', native_python(), '-I', '-S', '-B', '-c', SETTINGS,
                      action, str(identity.uid), json.dumps(owner, sort_keys=True)])
    return json.loads(result.stdout)


def prepare(identity, journal, *, apply, owner, allow_memory_maps=False):
    before = snapshot(identity, owner)
    changes = []
    if before['at_boot'] != '1' and apply and allow_memory_maps is True:
        step = {'id': 'openbsd-memory-maps', 'owner': 'root', 'before': before,
                'requested': {'at_boot': '1'}, 'status': 'started'}
        path = Path(journal)/'openbsd-memory-maps.json'
        atomic_json(path, step)
        observed = snapshot(identity, owner, 'apply')
        if observed['at_boot'] != '1':
            raise RuntimeError('OpenBSD map inspection boot setting was not configured')
        step.update(observed=observed, status='reboot-required' if observed['reboot_required'] else 'ready')
        atomic_json(path, step)
        changes.append(step)
        return changes, observed
    return changes, before

# A headless installation may have xbase and xshare but no xserv set.
XVFB = Path('/usr/X11R6/bin/Xvfb')
XSERV = inputs('openbsd-xserv')
INSTALL_XVFB = OBSERVE + r"""
import hashlib, json, os, sys, tempfile
expected = json.loads(sys.argv[3])
data = sys.stdin.buffer.read(expected['bytes'] + 1)
if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
    raise ValueError('unexpected Xvfb payload')
destination = protected_path('/usr/X11R6/bin', True)
with tempfile.NamedTemporaryFile(dir=destination) as temporary:
    temporary.write(data)
    temporary.flush()
    os.fchmod(temporary.fileno(), 0o755)
    os.fsync(temporary.fileno())
    observe_memory(int(sys.argv[1]), json.loads(sys.argv[2]))
    os.link(temporary.name, destination / 'Xvfb')
"""


def prepare_xvfb(identity, journal, *, apply, owner):
    changes = []
    target = f"/{identity.release}/{identity.arch}/xserv{identity.release.replace('.', '')}.tgz"
    if apply and not os.path.lexists(XVFB) and identity.system == 'OpenBSD' and XSERV['url'].endswith(target):
        with tempfile.TemporaryDirectory(dir=journal) as scratch:
            with tarfile.open(fetch_pinned(XSERV, scratch), 'r:gz') as archive:
                member = archive.getmember('./usr/X11R6/bin/Xvfb')
                if not member.isfile() or member.size != XSERV['xvfb']['bytes']:
                    raise ValueError('unexpected Xvfb member in OpenBSD xserv')
                payload = archive.extractfile(member).read()
        subprocess.run([identity.sudo, '-n', native_python(), '-I', '-S', '-B', '-c', INSTALL_XVFB,
                        str(identity.uid), json.dumps(owner), json.dumps(XSERV['xvfb'])],
                       input=payload, capture_output=True, check=True, timeout=60)
        if not os.access(protected_path(XVFB), os.X_OK):
            raise RuntimeError('OpenBSD xserv did not supply an executable Xvfb')
        changes.append({'id': 'openbsd-xvfb', 'owner': 'root', 'source': XSERV, 'status': 'ready'})
    return changes, XVFB.is_file() and os.access(XVFB, os.X_OK)
