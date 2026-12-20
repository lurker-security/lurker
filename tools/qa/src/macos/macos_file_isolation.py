"""Verify macOS dependency discovery inside each login-user E11 process."""

import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import stat

from lurker_lab.suites.file_crypto.file_discovery import discovery_candidates
from lurker_lab.suites.file_crypto.file_objects import identity
from .macos_guard import trusted_path


def executable_record(path):
    """Bind a selected tool or private CLI copy without following its final link."""
    path = Path(path)
    before = identity(path.lstat())
    mode = before['mode']
    if (not stat.S_ISREG(mode) or not mode & 0o111 or mode & 0o6022 or before['uid'] not in {0, os.getuid()}
            or not 0 < before['bytes'] <= 128 * 1024**2 or not os.access(path, os.X_OK)):
        raise ValueError('The selected E11 executable is unavailable or unsafe')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        if identity(os.fstat(fd)) != before:
            raise ValueError('The selected E11 executable changed before verification')
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if identity(os.fstat(fd)) != before or identity(path.lstat()) != before:
            raise ValueError('The selected E11 executable changed during verification')
    return before | {'sha256': digest}


def discovery_scope(missing, retained, control):
    retained = Path(retained)
    search_path = str(retained.parent)
    backend = {'gnupg': 'openssl', 'openssl': 'gnupg'}[missing]
    if str(retained) not in discovery_candidates(backend, search_path):
        raise ValueError('The retained executable is outside the product discovery paths')
    candidates = discovery_candidates(missing, search_path)
    # Cover both the Homebrew link and its current Cellar target. Include a real
    # control file so an already absent tool cannot hide an inactive sandbox.
    paths = {*candidates, str(control)}
    paths.update(str(Path(path).resolve()) for path in candidates)
    if any(not re.fullmatch(r'/[A-Za-z0-9@_+./-]+', path) for path in paths):
        raise ValueError('The Mac discovery path is not a safe sandbox literal')
    existing = []
    for path in sorted(paths):
        try:
            os.stat(path)
        except FileNotFoundError:
            continue
        existing.append(path)
    target = retained.resolve(strict=True)
    if str(control) not in existing or str(target) in paths:
        raise ValueError('The sandbox control is absent or the discovery paths overlap')
    return {'uid': os.getuid(), 'search_path': search_path, 'candidates': candidates,
            'paths': sorted(paths), 'existing': existing, 'retained': str(retained),
            'target': str(target), 'retained_record': executable_record(target)}


def check_discovery(scope):
    """Run inside sandbox-exec before the probe and every command, including age."""
    if (os.getuid() <= 0 or os.getuid() != os.geteuid() or os.getuid() != scope['uid']
            or os.environ['PATH'] != scope['search_path']):
        raise ValueError('The login user or discovery PATH differs from the probe')
    for path in scope['paths']:
        try:
            os.stat(path)
        except PermissionError:
            pass
        except FileNotFoundError:
            if path in scope['existing']:
                raise ValueError('A discovery entry disappeared during isolation at ' + path)
        else:
            raise ValueError('A missing backend discovery path is still visible at ' + path)
        if os.access(path, os.X_OK):
            raise ValueError('A missing backend discovery path is still executable at ' + path)
    if not os.access(scope['retained'], os.X_OK):
        raise ValueError('The retained backend is inaccessible')
    target = Path(scope['retained']).resolve(strict=True)
    if str(target) != scope['target'] or executable_record(target) != scope['retained_record']:
        raise ValueError('The retained backend changed at ' + scope['retained'])


def sandbox_prefix(python, scope):
    sandbox = trusted_path('/usr/bin/sandbox-exec')
    if not os.access(sandbox, os.X_OK):
        raise ValueError('The native Mac sandbox launcher is unavailable')
    literals = ' '.join('(literal ' + json.dumps(path) + ')' for path in scope['paths'])
    profile = '(version 1)(allow default)(deny file-read* process-exec (require-any ' + literals + '))'
    # The probe and each operation share the same profile, Python and search
    # path. Replace the checked process directly so the CLI inherits the deny rules.
    program = ''.join(inspect.getsource(function) for function in (identity, executable_record, check_discovery)) + """
import hashlib, json, os, stat, sys
from pathlib import Path
scope = json.loads(sys.argv[1])
check_discovery(scope)
if len(sys.argv) == 2:
    print(json.dumps(scope, sort_keys=True))
else:
    os.execv(sys.argv[2], sys.argv[2:])
"""
    return [str(sandbox), '-p', profile, python, '-I', '-S', '-B', '-c', program, json.dumps(scope, sort_keys=True)]
