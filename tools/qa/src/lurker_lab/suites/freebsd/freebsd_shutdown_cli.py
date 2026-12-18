"""Run the installed CLI against the private FreeBSD shutdown fixture."""

import argparse
from datetime import timedelta
import os
from pathlib import Path
import platform
import shutil
import stat
import sys

from lurker_lab.common.records import json_bytes
from lurker_lab.common.commands import utc_now, utc_text
from .freebsd_shutdown_payload import FIXTURE_ROOT, SHUTDOWN_CASES
from lurker_lab.suites.packages.pkg_guard import root_path
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.schema import digest
from lurker_lab.suites.interfaces.terminal import execute_terminal


CLI = '/usr/local/bin/lurker'
IMAGE_BYTES = 512 * 1024**2
MINIMUM_FREE = IMAGE_BYTES + 256 * 1024**2
PROMPTS = {'create': ['Passphrase: ', 'Confirm passphrase: '],
           'mount': ['Passphrase: '], 'unmount': []}


def volume_command(action, binary, mountpoint, *, case_id='F06'):
    filesystem, _ = SHUTDOWN_CASES[case_id]
    source = mountpoint.with_name('vault.img')
    if action == 'create':
        operands = ['--filesystem', filesystem, str(source), '--size=512MiB']
    elif action == 'mount':
        operands = [str(source), str(mountpoint)]
    elif action == 'unmount':
        operands = [str(source)]
    else:
        raise ValueError('unknown FreeBSD shutdown CLI action')
    return [binary, action, '--method', 'geli', '--color=never', *operands]


def verify_fixture(action, mountpoint, uid):
    if (not mountpoint.is_relative_to(FIXTURE_ROOT) or mountpoint == FIXTURE_ROOT or mountpoint.name == 'vault.img'
            or '..' in mountpoint.parts or any(ord(char) < 32 for char in str(mountpoint))):
        raise ValueError('use the assigned mountpoint under the private FreeBSD shutdown fixture')
    root_path(mountpoint.parent, directory=True)
    info = mountpoint.lstat()
    if (mountpoint.resolve(strict=True) != mountpoint or info.st_mode != stat.S_IFDIR | 0o700
            or info.st_uid != uid):
        raise ValueError('the FreeBSD shutdown mountpoint is not the original private caller directory')
    mounted = os.path.ismount(mountpoint)
    if action == 'unmount':
        if not mounted:
            raise ValueError('the expected populated shutdown fixture is not mounted')
    elif mounted or any(mountpoint.iterdir()):
        raise ValueError('the FreeBSD shutdown mountpoint must be empty and unmounted')
    source = mountpoint.with_name('vault.img')
    if action == 'create':
        if os.path.lexists(source):
            raise ValueError('the FreeBSD shutdown image already exists')
        free = shutil.disk_usage(mountpoint.parent).free
        if free < MINIMUM_FREE:
            raise ValueError(f'{mountpoint.parent} requires {MINIMUM_FREE} free bytes for the shutdown fixture. Available {free} bytes.')
    else:
        info = source.lstat()
        if (info.st_mode != stat.S_IFREG | 0o600 or info.st_uid != uid or info.st_nlink != 1
                or info.st_size != IMAGE_BYTES):
            raise ValueError('the FreeBSD shutdown image is not the original private 512 MiB file')


def run_action(args, secret):
    uid = os.getuid()
    if platform.system() != 'FreeBSD' or uid <= 0 or uid != os.geteuid():
        raise ValueError('the FreeBSD shutdown CLI must run as the assigned login user')
    binary, _ = administrator_file(CLI, digest(args.cli_sha256))
    sudo, _ = administrator_file(args.sudo)
    if binary != CLI:
        raise ValueError('the installed FreeBSD CLI has an unexpected path')
    verify_fixture(args.action, args.mountpoint, uid)
    if not args.work.is_absolute() or args.work.is_relative_to(FIXTURE_ROOT) or '..' in args.work.parts:
        raise ValueError('the FreeBSD shutdown CLI journal must be outside the test fixture')
    prompts = PROMPTS[args.action]
    if bool(secret) != bool(prompts):
        raise ValueError('supply a private credential on stdin only for create and mount')
    argv = [sudo, '-n', '--', *volume_command(args.action, binary, args.mountpoint, case_id=args.case)]
    environment = {'HOME': str(Path.home()), 'PATH': '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin'}
    timeout = 600
    result = execute_terminal(argv, args.work.parent, environment, args.work, timeout,
                              utc_text(utc_now() + timedelta(seconds=timeout)), prompts=prompts,
                              credentials=[secret] * len(prompts), python=sys.executable,
                              tools_archive=args.tools, tools_sha256=args.tools_sha256, withhold_output=True)
    return {'schema': 1, 'case': args.case, 'action': args.action,
            **{name: result[name] for name in ('status', 'exit', 'protocol_valid', 'protocol_error', 'prompts', 'retained')}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=PROMPTS)
    parser.add_argument('--case', choices=SHUTDOWN_CASES, default='F06')
    parser.add_argument('--mountpoint', required=True, type=Path)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--tools', required=True, type=Path)
    parser.add_argument('--tools-sha256', required=True)
    parser.add_argument('--cli-sha256', required=True)
    parser.add_argument('--sudo', default='/usr/local/bin/sudo')
    args = parser.parse_args()
    try:
        secret = sys.stdin.buffer.read(65)
        if len(secret) > 64:
            raise ValueError('the FreeBSD shutdown credential exceeds its private input limit')
        result = run_action(args, secret)
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        parser.exit(2, str(error) + '\n')
    sys.stdout.buffer.write(json_bytes(result))
    passed = result['status'] == 'completed' and result['exit'] == 0 and result['protocol_valid'] and not result['retained']
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
