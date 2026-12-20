"""Fixed S07 desktop input and helper observation in one owned process."""

import argparse
import os
from pathlib import Path
import platform
import stat
import subprocess

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bsd.bsd_desktop_trace import BSDDesktopTrace
from lurker_lab.suites.interfaces.helper_exec_client import HelperExecClient
from lurker_lab.suites.linux.linux_create_mismatch import linux_create_mismatch
from lurker_lab.suites.schema import digest, timestamp
from .x11_desktop import run_desktop


def home_entry_identity(info):
    return tuple(getattr(info, 'st_' + name) for name in
                 ('dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtime_ns', 'ctime_ns'))


def private_home_state(root):
    """Compare complete private home contents in memory, including directories."""
    root = Path(root)
    before = root.lstat()
    if (not stat.S_ISDIR(before.st_mode) or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) != 0o700):
        raise ValueError('desktop private home is unavailable')
    observed, total = {}, 0
    for path in sorted(root.rglob('*')):
        info = path.lstat()
        if info.st_uid != os.getuid() or stat.S_ISLNK(info.st_mode):
            raise ValueError('desktop private home contains an unowned entry or link')
        metadata = (info.st_mode, info.st_uid, info.st_gid)
        if stat.S_ISDIR(info.st_mode):
            value = metadata
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            total += info.st_size
            if total > 64 * 1024**2:
                raise ValueError('desktop private home exceeds its byte bound')
            value = (*metadata, info.st_size, sha256_file(path))
            if home_entry_identity(path.lstat()) != home_entry_identity(info):
                raise ValueError('desktop private home changed during observation')
        else:
            raise ValueError('desktop private home contains an unsupported entry')
        observed[str(path.relative_to(root))] = value
        if len(observed) > 4096:
            raise ValueError('desktop private home exceeds its entry bound')
    if home_entry_identity(root.lstat()) != home_entry_identity(before):
        raise ValueError('desktop private home changed during observation')
    return observed


def helper_processes_closed(client):
    return client is not None and (client.process is None or (client.process.poll() is not None
            and client.process.stdin.closed and not client.readers
            and all(record['process'].poll() is not None and not record['readers'] for record in client.controls.values())))


def run_mismatch(request):
    system = platform.system()
    bsd = system in {'FreeBSD', 'NetBSD', 'DragonFly', 'OpenBSD'}
    if (not isinstance(request, dict) or set(request) != {'schema', 'root', 'desktop', 'lock', 'helper_sha256', 'deadline'}
            or type(request['schema']) is not int or request['schema'] != 1
            or system not in {'Linux', 'FreeBSD', 'NetBSD', 'DragonFly', 'OpenBSD'} or os.getuid() == 0
            or not isinstance(request['lock'], dict) or request['lock'].get('uid') != os.getuid()):
        raise ValueError('desktop mismatch requires its assigned native login owner')
    digest(request['helper_sha256'])
    timestamp(request['deadline'])
    root = private_directory(request['root'])
    if Path(request['desktop']['root']) != root / 'display' or (root / 'result.json').exists():
        raise ValueError('desktop mismatch cannot replace its original private display or result')
    client = desktop = home_before = target_before = None
    result = {'schema': 1, 'scope': system.lower() + '-desktop-mismatch', 'status': 'failed', 'reason': 'desktop-mismatch-unverified',
              'desktop': None, 'mismatch': None, 'helper_execution': None, 'private_home_unchanged': False,
              'target_directory_unchanged': False, 'helper_processes_closed': False, 'cleanup': 'retained', 'retained': []}
    home = root / 'display/home'
    target = root / 'negative-target'

    def workflow(input_owner):
        nonlocal client, home_before, target_before
        # Observe both locations before starting the native observer. A
        # refusal must fail the case without losing the cleanup baseline.
        target.mkdir(mode=0o700)
        target_before = home_entry_identity(target.lstat())
        home_before = private_home_state(home)
        if bsd:
            client = BSDDesktopTrace(request['lock'], input_owner.application, request['desktop']['binary_sha256'],
                                         request['helper_sha256'])
            client.start()
        else:
            client = HelperExecClient(request['lock'], input_owner.application, request['helper_sha256'],
                                      root / 'helper-execution', request['deadline'])
            client.start()
            client.control('before')
            client.begin()
        result['mismatch'] = (linux_create_mismatch(input_owner, target, system=system) if bsd
                              else linux_create_mismatch(input_owner, target))
        return True

    def client_closed():
        return client is not None and (client.closed if bsd else helper_processes_closed(client))

    try:
        desktop = run_desktop(request['desktop'], workflow=workflow)
        result['desktop'] = desktop
        result['retained'] = desktop['retained'][:]
        normal_close = (desktop['cleanup'] == 'clean' and not desktop['retained']
                        and desktop['observations'].get('normal_close_sent') is True
                        and desktop['observations'].get('desktop_exit') == 0)
        if bsd and client is not None:
            result['helper_execution'] = client.finish(normal_close)
        result['private_home_unchanged'] = home_before is not None and private_home_state(home) == home_before
        result['target_directory_unchanged'] = (target_before is not None
                                                and home_entry_identity(target.lstat()) == target_before
                                                and not list(target.iterdir()))
        if desktop['status'] == 'passed' and normal_close and client is not None:
            if not bsd:
                client.control('after')
                result['helper_execution'] = client.finish()
            if (result['private_home_unchanged'] and result['target_directory_unchanged']
                    and (not bsd or (result['helper_execution'] or {}).get('state') == 'completed')):
                result.update(status='passed', reason='ok')
        elif desktop['status'] == 'blocked':
            result.update(status='blocked', reason='native-desktop-unavailable')
    except (OSError, ValueError, subprocess.SubprocessError):
        result.update(status='failed', reason='desktop-mismatch-observation-invalid')
    finally:
        result['helper_processes_closed'] = client_closed()
        if desktop is not None and desktop['cleanup'] == 'clean' and not desktop['retained'] and (client is None or result['helper_processes_closed']):
            result['cleanup'] = 'clean'
        if client is not None and not result['helper_processes_closed'] and client.process is not None:
            result['retained'].append({'role': 'helper-execution-observer', **(client.identity or {'pid': client.process.pid})})
        atomic_json(root / 'result.json', result)
        if client is not None and not bsd:
            client.wait()
        closed = client is None or client_closed()
        display_closed = desktop is not None and desktop['cleanup'] == 'clean' and not desktop['retained']
        if desktop is not None and not display_closed and (root / 'display/eventual.json').is_file():
            eventual = read_json(root / 'display/eventual.json')
            display_closed = eventual.get('cleanup') == 'clean' and not eventual.get('retained')
        atomic_json(root / 'eventual.json', {'schema': 1, 'helper_processes_closed': closed,
                    'desktop_resources_closed': display_closed, 'cleanup': 'clean' if closed and display_closed else 'retained'})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Run the fixed native desktop mismatch flow')
    parser.add_argument('--request', required=True)
    args = parser.parse_args(argv)
    path = Path(args.request)
    if path.stat().st_size > 65536:
        raise ValueError('desktop mismatch request exceeds its byte bound')
    return 0 if run_mismatch(read_json(path))['status'] == 'passed' else 1
