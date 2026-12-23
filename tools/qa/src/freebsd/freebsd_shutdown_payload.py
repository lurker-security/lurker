"""Run the fixed shutdown payload as the FreeBSD login user on the assigned GELI mount."""

import argparse
import os
from pathlib import Path
import platform
import pwd
import re
import subprocess
import sys

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.mount_probe import NativeMountProbe, compile_mount_probe
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, run_payload_phase
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import payload_expectations


FIXTURE_ROOT = Path('/srv/build/lurker/protected/lab/freebsd-shutdown-fixture')
BOOT_QUERY = ['/sbin/sysctl', '-n', 'kern.boottime']
SHUTDOWN_CASES = {'F06': ('xfs', 'fusefs'), 'V10': ('ufs2', 'ufs')}


def mounted_target(receipt, account, boot):
    if (not isinstance(receipt, dict) or receipt.get('status') != 'mounted'
            or receipt.get('account') != account or receipt.get('boot') != boot):
        raise ValueError('the FreeBSD payload requires its original current-boot mount receipt')
    target = Path(receipt['mountpoint'])
    source = Path(receipt['backing']['path'])
    for path in (target, source):
        if path == FIXTURE_ROOT or not path.is_relative_to(FIXTURE_ROOT) or '..' in path.parts:
            raise ValueError('the FreeBSD payload requires its assigned private fixture paths')
    provider = receipt['mounted_provider']
    if (source.is_relative_to(target) or re.fullmatch(r'/dev/md(?:0|[1-9][0-9]*)\.eli', provider) is None
            or not isinstance(receipt.get('guest'), dict) or receipt['backing'].get('bytes') != 512 * 1024**2):
        raise ValueError('the FreeBSD payload requires its original GELI backing image and provider')
    return str(target), provider


def pinned_files(phase, result):
    expected = payload_expectations(phase)
    files = result.get('files')
    if (result.get('phase') != phase or result.get('status') != 'PASS' or not isinstance(files, dict)
            or files.keys() != expected.keys()
            or any({key: files[name].get(key) for key in fields} != fields for name, fields in expected.items())):
        raise ValueError('the FreeBSD payload differs from the fixed file lengths or hashes')
    return expected


def check_before_reboot(before, mounted, *, case_id='F06'):
    if (not isinstance(before, dict) or before.get('schema') != 1 or before.get('case') != case_id
            or before.get('status') != 'PASS' or not isinstance(before.get('mount'), dict)
            or not isinstance(before.get('payload'), dict)):
        raise ValueError('the FreeBSD reopen requires the original passing append result')
    prior = before['mount']
    boot = prior.get('boot')
    filesystem = SHUTDOWN_CASES[case_id][1]
    if (not isinstance(boot, str) or boot == mounted['boot']
            or any(prior.get(key) != mounted[key] for key in ('mountpoint', 'guest', 'account', 'cohort_sha256'))
            or any(receipt.get('mount_filesystem', 'fusefs') != filesystem for receipt in (prior, mounted))
            or not isinstance(prior.get('backing'), dict)
            or any(prior['backing'].get(key) != mounted['backing'][key] for key in ('path', 'inode', 'bytes'))):
        raise ValueError('the FreeBSD reopen requires a new boot of the same guest with the original GELI image')
    return pinned_files('append', before['payload'])


def run_phase(phase, receipt, work, inputs, compiler, before, *, case_id='F06'):
    uid = os.getuid()
    if platform.system() != 'FreeBSD' or uid <= 0 or uid != os.geteuid():
        raise ValueError('the FreeBSD payload must run as the assigned login user')
    boot = subprocess.run(BOOT_QUERY, capture_output=True, check=True, text=True, timeout=10,
                          env={'LC_ALL': 'C', 'TZ': 'UTC'}).stdout.strip()
    target, provider = mounted_target(receipt, pwd.getpwuid(uid).pw_name, boot)
    filesystem = SHUTDOWN_CASES[case_id][1]
    if receipt.get('mount_filesystem', 'fusefs') != filesystem:
        raise ValueError('the FreeBSD payload requires its assigned native filesystem')
    expected = check_before_reboot(before, receipt, case_id=case_id) if phase == 'verify' else None
    if (not work.is_absolute() or work.parent != work.parent.resolve(strict=True)
            or work.is_relative_to(FIXTURE_ROOT) or inputs.is_relative_to(FIXTURE_ROOT)):
        raise ValueError('the FreeBSD payload requires new work outside the test fixture')
    data = load_payload_inputs(inputs)
    work.mkdir(mode=0o700)

    def compile_native(argv):
        result = subprocess.run(argv, capture_output=True, timeout=60, check=False)
        return {'exit': result.returncode, 'stderr': result.stderr}

    compiled = compile_mount_probe(work / 'native', compiler, compile_native)
    probe = NativeMountProbe(compiled)
    observed = probe.read_mount(target)
    if (observed['source'] != provider or observed['filesystem'] != filesystem or observed['readonly']
            or observed['root']['uid'] != uid or observed['root']['gid'] != os.getgid()
            or observed['root']['mode'] != 0o40700):
        raise ValueError('the FreeBSD payload descriptor differs from its original writable caller mount')
    with MountGuard(target, observed, uid, probe=probe) as guard:
        payload = run_payload_phase(guard, data, phase, work / 'payload')
    fixed = pinned_files(phase, payload)
    if expected is not None and expected != fixed:
        raise ValueError('the FreeBSD reopen hashes differ from the append result')
    return {'schema': 1, 'case': case_id, 'status': 'PASS', 'mount': receipt, 'payload': payload, 'files': fixed}


def bounded_record(stream):
    raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError('the FreeBSD payload receipt exceeds its size limit')
    return load_json(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('write', 'append', 'verify'))
    parser.add_argument('--case', choices=SHUTDOWN_CASES, default='F06')
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, default=Path('/usr/bin/cc'))
    parser.add_argument('--before', type=Path, help='Original append result before reboot')
    args = parser.parse_args()
    if (args.before is not None) != (args.phase == 'verify'):
        parser.error('Use --before for the verify phase after reboot')
    try:
        before = None
        if args.before:
            with args.before.open('rb') as stream:
                before = bounded_record(stream)
        receipt = run_phase(args.phase, bounded_record(sys.stdin.buffer), args.work, args.inputs, args.compiler, before,
                            case_id=args.case)
    except PayloadFailure as error:
        sys.stdout.buffer.write(json_bytes(error.receipt))
        return 1
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, str(error) + '\n')
    sys.stdout.buffer.write(json_bytes(receipt))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
