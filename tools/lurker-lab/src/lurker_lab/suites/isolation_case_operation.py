"""Typed file-case operations on an existing preparation; no executable input."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .isolation_case import FILE_CASE_COMMANDS, run_file_case
from .isolation_retirement import retire_file_case
from .isolation_root import ROOT_BASE, guard_owner, root_path, root_record


def inspect_file_case(journal, claim):
    if (journal/'retired.json').exists():
        if os.path.lexists(journal/'root'):
            raise ValueError('retired isolated file root was recreated')
        return root_record(journal/'retired.json')
    result = {'schema': 1, 'state': 'file-case-not-started', 'transaction': claim['transaction'], 'lock': claim['lock']}
    case = journal/'runs/file-case'
    if not os.path.lexists(case):
        return result
    root_path(case, True)
    owner = root_record(case/'intent.json')
    prepared = root_record(journal/'prepared.json')
    digest = hashlib.sha256(json.dumps(claim['specification'], sort_keys=True).encode()).hexdigest()
    if (owner['kind'] != 'file-case' or owner['transaction'] != claim['transaction'] or owner['lock'] != claim['lock']
            or owner['specification_sha256'] != digest or prepared['specification_sha256'] != digest):
        raise ValueError('isolated file observation changed its original case or preparation owner')
    if (case/'result.json').exists():
        value = root_record(case/'result.json')
        if value['transaction'] != claim['transaction'] or value['lock'] != claim['lock'] or value['supervisor'] != owner['supervisor']:
            raise ValueError('isolated file observation changed its original terminal result')
        return value
    # Read only atomic metadata publications. Do not take the supervisor's
    # exclusive lock, inspect private work, mutate probe labels, or infer exit
    # from a missing result, observation timeout, or returning marker.
    result.update(state='file-case-uncertain', supervisor=owner['supervisor'], commands={})
    for name in FILE_CASE_COMMANDS:
        run = case/name
        if not os.path.lexists(run):
            continue
        root_path(run, True)
        result['commands'][name] = {kind: root_record(run/(kind+'.json')) for kind in (
            'pid', 'child', 'observation', 'terminal', 'child-terminal', 'result') if (run/(kind+'.json')).exists()}
    return result


def file_case_operation(request):
    if (not isinstance(request, dict) or set(request) != {'schema', 'action', 'transaction', 'lock'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in ('file-case', 'inspect-file-case', 'retire-file-case')
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None):
        raise ValueError('invalid isolated file case administrator request')
    guard_owner(request['lock'])
    base = Path(ROOT_BASE)
    if request['action'] == 'inspect-file-case' and not os.path.lexists(base):
        root_path(base.parent, True)
        return {'schema': 1, 'state': 'absent', 'transaction': request['transaction'], 'lock': request['lock']}
    root_path(base, True)
    if request['action'] == 'inspect-file-case' and not os.path.lexists(base/request['transaction']):
        return {'schema': 1, 'state': 'absent', 'transaction': request['transaction'], 'lock': request['lock']}
    journal = root_path(base/request['transaction'], True)
    if stat.S_IMODE(journal.stat().st_mode) != 0o700:
        raise ValueError('isolated file case journal is not private')
    claim = root_record(journal/'claim.json')
    if (claim['transaction'] != request['transaction'] or claim['lock'] != request['lock']
            or claim['specification'].get('schema') != 3):
        raise ValueError('isolated file case changed its original public-input claim')
    if request['action'] == 'inspect-file-case':
        return inspect_file_case(journal, claim)
    descriptor = os.open(journal/'guard', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'a+b') as guard:
        info = os.fstat(guard.fileno())
        if info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('isolated file case guard changed its protected identity')
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if request['action'] == 'retire-file-case':
            return retire_file_case(journal, claim)
        if (journal/'retire.intent.json').exists() or (journal/'retired.json').exists():
            raise ValueError('isolated file case cannot start after retirement')
        return run_file_case(journal, claim)
