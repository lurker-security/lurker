"""Execute one fixed E11 command under its original private case supervisor."""

import errno
import os
from pathlib import Path
import pwd
import platform
import select
import stat
import time

from .isolation_child import confined_child
from .isolation_commands import isolation_command
from .isolation_devfs import expose_private_terminal, retire_private_terminal
from .isolation_execution_root import inspect_execution_root
from .isolation_root import guard_owner, root_directory, root_path, root_record, save_record
from .isolation_references import root_references
from .isolation_startup import admit_confined_child, startup_process, startup_query
from .isolation_terminal import observe_private_terminal, validate_private_terminal


def run_isolated_file_command(journal, claim, name, credential):
    """No public request can select arguments, environment values, or a secret."""
    if os.getuid() != 0 or os.geteuid() != 0:
        raise ValueError('isolated file command requires its administrator supervisor')
    command = isolation_command(claim, name)
    credentials = [credential] * len(command['prompts'])
    validate_private_terminal(command['prompts'], credentials, command['diagnostics'], command['seconds'])
    guard_owner(claim['lock'])
    prepared, tree = inspect_execution_root(journal, claim)
    case = root_path(journal/'runs/file-case', True)
    if os.path.lexists(case/name):
        raise ValueError('isolated file command already has an original operation; observe it')
    owner = root_record(case/'intent.json')
    supervisor = startup_process(startup_query(case), os.getpid())
    if (owner.get('kind') != 'file-case' or owner['transaction'] != claim['transaction']
            or owner['lock'] != claim['lock'] or owner['supervisor'] != supervisor):
        raise ValueError('isolated file command differs from its original case supervisor')
    root = Path(prepared['root'])
    references = root_references(root, [str(root/record['path'].lstrip('/')) for record in tree
                                       if not stat.S_ISCHR(record['mode'])], startup_query(case), platform.system())
    if references['processes']:
        raise ValueError('isolated file command has a previous native root or file user')
    run = root_directory(case/name, 0o700)
    query = startup_query(run)
    account = pwd.getpwuid(claim['lock']['uid'])
    identity = {key: prepared['tree'][0][key] for key in ('device', 'inode')}
    save_record(run/'intent.json', {'schema': 1, 'transaction': claim['transaction'], 'lock': claim['lock'],
                'supervisor': supervisor, 'command': name, 'argv': command['argv'], 'root': identity,
                'prompts': [value.decode('ascii') for value in command['prompts']],
                'diagnostic_ids': sorted(command['diagnostics']), 'observation_seconds': command['seconds']})
    master = slave = incoming = outgoing = gate_in = gate_out = None
    child = terminal_device = terminal_exit = None
    reaped, eof = False, False
    def discard(wait):
        nonlocal eof
        if eof or master is None:
            time.sleep(wait)
            return
        if not select.select([master], [], [], wait)[0]:
            return
        try:
            data = os.read(master, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            data = b''
        if not data:
            eof = True
    def emit(kind, value):
        nonlocal reaped, terminal_exit
        if kind == 'terminal':
            reaped, terminal_exit = True, value['exit']
        save_record(run/(kind+'.json'), value)
    try:
        master, slave = os.openpty()
        os.fchown(slave, account.pw_uid, account.pw_gid)
        os.fchmod(slave, 0o600)
        if prepared.get('devfs') is not None:
            terminal_device = expose_private_terminal(journal, root, prepared['devfs'], slave, account.pw_uid, account.pw_gid)
        incoming, outgoing = os.pipe()
        gate_in, gate_out = os.pipe()
        child = os.fork()
        if child == 0:
            try:
                confined_child(str(root), identity, {'uid': account.pw_uid, 'gid': account.pw_gid},
                               command['argv'], command['environment'], slave, outgoing, gate_in)
            except BaseException:
                os._exit(125)
        for descriptor in (slave, outgoing, gate_in):
            os.close(descriptor)
        slave = outgoing = gate_in = None
        proof, process = admit_confined_child(run, claim, prepared, child, incoming, gate_out, account, query)
        os.close(gate_out)
        gate_out = None
        observed = observe_private_terminal(master, child, command['prompts'], credentials,
                                            command['diagnostics'], command['seconds'], emit)
        result = {'schema': 1, 'state': 'file-command-terminal', 'transaction': claim['transaction'], 'lock': claim['lock'],
                  'command': name, 'supervisor': supervisor, 'process': process, 'preexec': proof,
                  'observation': observed['observation'], 'terminal': observed['terminal']}
        save_record(run/'result.json', result)
        return result
    finally:
        if gate_out is not None:
            os.close(gate_out)
            gate_out = None
        if child is not None and child > 0:
            while not reaped:
                try:
                    discard(0.1)
                except OSError:
                    time.sleep(0.1)
                found, status = os.waitpid(child, os.WNOHANG)
                if found:
                    reaped, terminal_exit = True, os.waitstatus_to_exitcode(status)
            save_record(run/'child-terminal.json', {'schema': 1, 'pid': child, 'exit': terminal_exit,
                                                   'supervisor': supervisor, 'reaped': True})
        if terminal_device is not None:
            retire_private_terminal(journal, root, prepared['devfs'], terminal_device)
        for descriptor in (master, slave, incoming, outgoing, gate_in, gate_out):
            if descriptor is not None:
                os.close(descriptor)
