"""S02 installed helper protocol and native no-resource assertions."""

import os
from pathlib import Path
import platform

from .helper_protocol import INVALID_REQUEST, capabilities_match, helper_json, invalid_request_refused
from .helper_recipe import helper_smoke_recipe
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_helper, installed_package_unchanged
from lurker_lab.suites.storage.storage_inventory import capture_storage


def private_home_unchanged(environment, original):
    for name, expected in original.items():
        descriptor = None
        try:
            descriptor = os.open(environment[name], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(descriptor)
            if (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode) != expected:
                return False
            with os.scandir(descriptor) as entries:
                if next(entries, None) is not None:
                    return False
            current = Path(environment[name]).lstat()
            if (current.st_dev, current.st_ino, current.st_uid, current.st_gid, current.st_mode) != expected:
                return False
        except OSError:
            return False
        finally:
            if descriptor is not None:
                os.close(descriptor)
    return True


def helper_response(case, binary, action, label, environment, control_input=None):
    result = case.operation(label, [binary, action], case.work, environment, timeout_seconds=30, control_input=control_input)
    details = {'argv':result['argv'], 'exit_value':result['exit'], 'duration_ms':result['duration_ms'],
               'log':result['published_log'], 'failure_reason':'timeout' if result['status']=='timeout' else 'assertion'}
    case.check(label+'-completed', result['status']=='completed' and not case.retained, **details)
    case.check(label+'-exit', result['exit'])
    try:
        with Path(result['log']).open('rb') as stream:
            value = helper_json(stream.read(65537))
    except OSError:
        value = None
    case.check(label+'-json', value is not None)
    return value


def helper_smoke(case, inputs, identity, state):
    expected = helper_smoke_recipe(identity.host_id)
    if (identity.system != platform.system() or identity.system != expected['parameters']['system']
            or case.recipe['parameters'] != expected['parameters'] or case.planned['key'] != expected['key']
            or os.geteuid() == 0 or identity.uid != os.getuid()):
        raise ValueError('helper smoke requires its assigned login-user native recipe')
    binary = installed_helper(case, state)
    environment = private_environment(case, inputs)
    original = {}
    for name in ('HOME', 'TMPDIR'):
        info = Path(environment[name]).lstat()
        original[name] = (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)
    _, before = capture_storage(case, inputs, identity, environment, 'storage-before')
    if case.retained:
        case.check('storage-inventory-readable', False, failure_reason='timeout')
    if before.get('valid') is not True:
        case.block('setup', {'capability':'native-storage-inventory', 'error':before.get('error','native inventory unavailable')})
    case.check('storage-inventory-readable', True)
    case.cleanup = 'unknown'
    ready = False
    try:
        capabilities = helper_response(case, binary, 'capabilities', 'capabilities', environment)
        case.check('capabilities-match', capabilities_match(capabilities, expected['parameters']['capabilities']))
        response = helper_response(case, binary, 'run', 'invalid-request', environment, INVALID_REQUEST)
        case.check('invalid-request-refused', invalid_request_refused(response))
        case.check('private-home-unchanged', private_home_unchanged(environment, original))
        try:
            observed = installed_package_unchanged(state)
        except (OSError, ValueError, KeyError, TypeError):
            observed = {'bytes_match':False, 'admin_owned':False}
        case.add_evidence('installed-source-final', observed)
        case.check('installed-source-unchanged', observed.get('bytes_match') is True and observed.get('admin_owned') is True)
        ready = True
    finally:
        if case.retained:
            case.cleanup = 'unknown'
        else:
            try:
                _, after = capture_storage(case, inputs, identity, environment, 'storage-after', cleanup=True)
            except (OSError, ValueError, KeyError, TypeError):
                after = {'valid':False}
                case.add_evidence('storage-after-error', {'valid':False, 'error':'final native storage observation unavailable'})
            same = after.get('valid') is True and after == before and not case.retained
            private = private_home_unchanged(environment, original)
            case.add_evidence('helper-cleanup', {'storage_unchanged':same, 'private_home_unchanged':private})
            case.cleanup = 'clean' if same and private else 'retained'
            if not same or not private:
                case.retained.append({'kind':'helper-smoke-inventory', 'operation':str(case.work), 'reason':'protocol'})
            if ready and case.status == 'PASS':
                case.check('storage-unchanged', same and private)
