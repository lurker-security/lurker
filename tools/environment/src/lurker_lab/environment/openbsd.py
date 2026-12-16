"""Configure the documented OpenBSD prerequisite for native process maps."""

import inspect
import json
from pathlib import Path

from lurker_lab.common.records import atomic_json
from lurker_lab.common.openbsd_configuration import NATIVE_PYTHON, OBSERVE, observe_memory, protected_path
from .packages import command


def publish_memory(original, updated, identity, check_owner, read_configuration):
    import hashlib
    import os
    from pathlib import Path
    import stat
    import tempfile
    check_owner()
    if read_configuration() != (original, identity):
        raise ValueError('OpenBSD sysctl configuration changed before publication')
    directory = Path('/var/db/lurker-lab/openbsd-settings')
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
    protected_path(NATIVE_PYTHON)
    result = command([identity.sudo, '-n', NATIVE_PYTHON, '-I', '-S', '-B', '-c', SETTINGS,
                      action, str(identity.uid), json.dumps(owner, sort_keys=True)])
    return json.loads(result.stdout)


def prepare(identity, journal, *, apply, owner):
    before = snapshot(identity, owner)
    changes = []
    if before['at_boot'] != '1' and apply:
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
