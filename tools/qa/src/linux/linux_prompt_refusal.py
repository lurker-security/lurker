"""Cancel only an owned, rejected format prompt before any input."""

import inspect

from .linux_cryptsetup_policy import (cryptsetup_create_policy, cryptsetup_policy_primitives_source,
                                      native_cryptsetup_tool)
from .linux_process_identity import linux_process_identity, linux_process_stat
from .linux_vault_stage import vault_stage


def refused_login_create(result, image):
    """Match the unselected VeraCrypt mode before the CLI dispatched a creator."""
    return (result['status'] == 'protocol-error' and result['protocol_valid'] is False
            and result['protocol_error'] == 'unexpected-credential-prompt'
            and result['prompts'] == 0 and result['retained'] is True and result['exit'] is None
            and result['terminal_eof'] is False and result['loop_proof_processes'] == []
            and 'lease_retirement' not in result
            and result['argv'] == ['/usr/lib/lurker/bin/lurker', 'create', '--method', 'veracrypt', '--cipher',
                                   'aes', '--filesystem', 'ext4', image, '--size=512MiB'])


def refused_format(result, image):
    """Deadlines and uncertain input never authorize cancellation."""
    return (result['status'] == 'protocol-error' and result['protocol_valid'] is False
            and result['protocol_error'] == 'storage-prompt-source-mismatch'
            and result['prompts'] == 0 and result['retained'] is True and result['exit'] is None
            and result['terminal_eof'] is False and result['loop_proof_processes'] == []
            and result['lease_retirement'] == {'required': True, 'complete': False, 'observation': None}
            and result['argv'] == ['/usr/lib/lurker/bin/lurker', 'create', image, '--size=512MiB'])


def check_formatter(result, claim, sha):
    import hashlib
    import os
    from pathlib import Path

    cli, guardian = result['process'], result['guardian']
    pid = cli['pid']
    uid = claim['lock']['uid']
    if os.getuid() != uid or os.geteuid() != uid or uid == 0:
        raise ValueError('The login user must own the original terminal.')
    for entry in (cli, guardian):
        record = linux_process_identity(entry['pid'])
        birth = f"linux:{record['boot']}:{record['start_ticks']}"
        if (entry['signature'] != birth or record['boot'] != claim['lock']['boot']
                or record['uids'] != [uid] * 4 or record['state'] != 'S'):
            raise ValueError('The original terminal process changed.')
    proc = Path('/proc') / str(pid)
    if (linux_process_stat(pid)['ppid'] != guardian['pid'] or os.getsid(pid) != pid
            or os.readlink(proc / 'exe') != result['argv'][0]
            or hashlib.sha256((proc / 'exe').read_bytes()).hexdigest() != sha
            or (proc / 'cmdline').read_bytes() != b''.join(os.fsencode(s) + b'\0' for s in result['argv'])):
        raise ValueError('The installed CLI changed.')
    children = (proc / 'task' / str(pid) / 'children').read_text().split()
    if refused_login_create(result, claim['image']):
        if children or os.listdir(claim['source_parent']) or os.listdir(claim['mountpoint']):
            raise ValueError('The original login prompt has an active creator or file.')
        check_terminal(proc, proc)
        return linux_process_identity(pid), None
    if len(children) != 1:
        raise ValueError('The original CLI must have one format process.')
    child = int(children[0])
    crypto = linux_process_identity(child)
    native = Path('/proc') / str(child)
    tool = native_cryptsetup_tool()
    if (crypto['ppid'] != pid or crypto['uids'] != [uid] * 4 or crypto['state'] != 'S'
            or crypto['session'] != pid or crypto['process_group'] != pid
            or not os.path.samefile(native / 'exe', tool['path'])
            or (native / 'task' / str(child) / 'children').read_text().strip()):
        raise ValueError('The terminal has a different format process.')
    arguments = (native / 'cmdline').read_bytes().split(b'\0')
    if arguments.pop() or not arguments:
        raise ValueError('The format arguments are incomplete.')
    descriptor = os.fsdecode(arguments[-1])
    cryptsetup_create_policy(arguments, descriptor, 'format')
    _, source = vault_stage(claim['image'], uid, descriptor=descriptor, pid=pid)
    check_terminal(proc, native)
    return crypto, source


def check_terminal(proc, native):
    import os
    import re
    import termios

    tty = os.readlink(proc / 'fd/0')
    if not re.fullmatch(r'/dev/pts/[0-9]+', tty) or any(os.readlink(native / 'fd' / str(n)) != tty for n in range(3)):
        raise ValueError('The format process must use the original terminal.')
    fd = os.open(tty, os.O_NOCTTY | os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        if termios.tcgetattr(fd)[3] & termios.ECHO:
            raise ValueError('The rejected password prompt is no longer active.')
    finally:
        os.close(fd)


def cancel_refusal(request):
    import json
    import os
    from pathlib import Path
    import signal
    import time

    result, claim = request['result'], request['claim']
    folder = Path(result['log']).parent
    if (not (refused_format(result, claim['image']) or refused_login_create(result, claim['image']))
            or claim['source'] is not None
            or folder.resolve(strict=True) != folder or folder.name != 'create'
            or folder.lstat().st_uid != os.getuid() or folder.lstat().st_mode & 0o077
            or os.path.lexists(claim['image'])):
        raise ValueError('This case has no rejected initial format prompt.')
    def read(name):
        path = folder / (name + '.json')
        if path.is_symlink() or path.lstat().st_uid != os.getuid() or path.stat().st_size > 131072:
            raise ValueError('The original terminal record changed.')
        return json.loads(path.read_bytes())
    if (read('guardian') != result['guardian'] or read('child') != result['process']
            or read('observation') != result
            or (read('result') | {'argv': result['argv'], 'log': result['log']}) != result
            or read('intent')['argv'] != result['argv'] or read('intent')['storage_context']['lock'] != claim['lock']):
        raise ValueError('The original terminal and the collected result differ.')

    eventual = folder / 'eventual.json'
    if not eventual.exists():
        original = check_formatter(result, claim, request['sha256'])
        fd = os.pidfd_open(original[0]['pid'])
        try:
            if original != check_formatter(result, claim, request['sha256']) or eventual.exists():
                raise ValueError('The format process changed before cancellation.')
            # Only the original login user's blocked reader receives the interrupt.
            signal.pidfd_send_signal(fd, signal.SIGINT)
        finally:
            os.close(fd)
    for _ in range(200):
        if eventual.exists() and not any(Path('/proc', str(result[role]['pid'])).exists()
                                         for role in ('guardian', 'process')):
            ended = read('eventual')
            if (ended['process'] != result['process'] or type(ended['exit']) is not int or ended['exit'] == 0
                    or os.listdir(claim['source_parent']) or os.listdir(claim['mountpoint'])):
                raise ValueError('The rejected operation did not release its source.')
            return {'refused': True, 'prompts': 0, 'exit': ended['exit'], 'reaped': True}
        time.sleep(0.1)
    raise ValueError('The original terminal did not close.')


def refusal_program():
    functions = (refused_format, refused_login_create, check_terminal, check_formatter, cancel_refusal)
    return (cryptsetup_policy_primitives_source() + '\n'
            + '\n'.join(inspect.getsource(f) for f in functions)
            + '\nprint(json.dumps(cancel_refusal(json.load(sys.stdin))))\n')
