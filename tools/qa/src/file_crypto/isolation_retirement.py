"""Retire only a stopped E11 supervisor's verified, bounded private runtime."""

import os
import platform
import shutil
import stat

from .isolation_case import FILE_CASE_COMMANDS
from .isolation_devfs import retire_file_devfs
from .isolation_execution_root import inspect_execution_root
from .isolation_references import root_references
from .isolation_root import root_path, root_record, root_tree, save_record
from .isolation_startup import startup_query


def retire_file_case(journal, claim):
    if (journal/'retired.json').exists():
        retired = root_record(journal/'retired.json')
        if (os.path.lexists(journal/'root') or retired['state'] != 'retired-file-case'
                or retired['transaction'] != claim['transaction'] or retired['lock'] != claim['lock']):
            raise ValueError('isolated file retirement changed its original root or owner')
        return retired
    if (journal/'retire.intent.json').exists():
        raise ValueError('isolated file retirement is uncertain; observe its original owner')
    case = root_path(journal/'runs/file-case', True)
    owner = root_record(case/'intent.json')
    if owner['kind'] != 'file-case' or owner['transaction'] != claim['transaction'] or owner['lock'] != claim['lock']:
        raise ValueError('isolated file retirement changed its original case owner')
    query = startup_query(case)
    supervisor = owner['supervisor']
    observed = query(['/bin/ps', '-p', str(supervisor['pid']), '-o', 'lstart='])
    signature = observed['stdout'].strip()
    absent = observed == {'exit': 1, 'stdout': '', 'stderr': ''}
    replaced = observed['exit'] == 0 and signature and signature != supervisor['signature'] and not observed['stderr']
    if not (absent or replaced):
        raise ValueError('isolated file original supervisor is live or uncertain')
    prepared, tree = inspect_execution_root(journal, claim)
    if owner['specification_sha256'] != prepared['specification_sha256']:
        raise ValueError('isolated file retirement changed its original preparation digest')
    executed = False
    commands = []
    for name in FILE_CASE_COMMANDS:
        run = case/name
        if not os.path.lexists(run):
            continue
        root_path(run, True)
        intent = root_record(run/'intent.json')
        if intent['transaction'] != claim['transaction'] or intent['lock'] != claim['lock'] or intent['supervisor'] != supervisor:
            raise ValueError('isolated file command changed its original supervisor')
        if (run/'pid.json').exists():
            child, terminal = root_record(run/'pid.json'), root_record(run/'child-terminal.json')
            if (terminal['pid'] != child['pid'] or terminal['supervisor'] != supervisor
                    or terminal.get('reaped') is not True or type(terminal['exit']) is not int
                    or not -128 <= terminal['exit'] <= 255):
                raise ValueError('isolated file command lacks its original child termination proof')
            commands.append({'command': name, 'pid': child['pid'], 'exit': terminal['exit']})
        if (run/'exec.intent.json').exists():
            process, execution = root_record(run/'child.json'), root_record(run/'exec.intent.json')
            if (not (run/'pid.json').exists() or process['pid'] != child['pid'] or execution['process'] != process
                    or execution['root'] != {key: tree[0][key] for key in ('device', 'inode')}):
                raise ValueError('isolated file execution changed its original process or root')
            executed = True
    root = root_path(journal/'root', True)
    references = root_references(root, [str(root/entry['path'].lstrip('/')) for entry in tree
                                       if not stat.S_ISCHR(entry['mode'])], query, platform.system())
    if references['processes'] or inspect_execution_root(journal, claim)[1] != tree:
        raise ValueError('isolated file root has native users or changed during retirement observation')
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError('isolated file retirement requires descriptor-based removal')
    save_record(journal/'retire.intent.json', {'schema': 1, 'transaction': claim['transaction'], 'lock': claim['lock'],
                'root': references['root'], 'supervisor': supervisor, 'supervisor_state': 'absent' if absent else 'replaced',
                'commands': commands, 'references': references})
    if prepared.get('devfs') is not None:
        retire_file_devfs(journal, root, prepared['devfs'])
        after = root_tree(root)
        if [entry for entry in after if entry['path'] != '/dev'] != [entry for entry in tree if entry['path'] != '/dev']:
            raise ValueError('isolated file ordinary tree changed during device retirement')
    shutil.rmtree(root)
    if os.path.lexists(root):
        raise ValueError('isolated file root retirement did not finish')
    result = {'schema': 1, 'state': 'retired-file-case', 'transaction': claim['transaction'], 'lock': claim['lock'],
              'root_absent': True, 'execution_started': executed, 'private_payloads_removed': True,
              'supervisor_state': 'absent' if absent else 'replaced', 'commands': commands, 'references': references}
    save_record(journal/'retired.json', result)
    return result
