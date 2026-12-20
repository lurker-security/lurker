"""Fixed E11 case sequence and predefined facts; every credential stays in RAM."""

import os
from pathlib import Path
import platform
import stat

from lurker_lab.suites.planning.catalog import BITCOIN
from lurker_lab.suites.packages.elf_runtime import file_identity
from .isolation_execution import run_isolated_file_command
from .isolation_execution_root import inspect_execution_root
from .isolation_input import public_input_bytes
from .isolation_references import root_references
from .isolation_root import inspect_prepared, root_directory, root_path, root_record, save_record
from .isolation_startup import startup_process, startup_query


FILE_CASE_COMMANDS = ('backend-version', 'missing-backend', 'age-encrypt', 'age-decrypt')


def file_case_facts(journal, claim):
    prepared, tree = inspect_execution_root(journal, claim)
    root = Path(prepared['root'])
    query = startup_query(journal/'runs/file-case')
    references = root_references(root, [str(root/entry['path'].lstrip('/')) for entry in tree
                                       if not stat.S_ISCHR(entry['mode'])], query, platform.system())
    if references['processes'] or inspect_execution_root(journal, claim)[1] != tree:
        raise ValueError('isolated file case still has native users or a changing private tree')
    records = {record['path']: record for record in tree}
    payload = '/work/payload/'
    cipher, restored = (records.get(payload+name, {}) for name in ('encrypted.age', 'restored.pdf'))
    def private(record):
        return (stat.S_ISREG(record.get('mode', 0)) and record.get('uid') == claim['lock']['uid']
                and stat.S_IMODE(record['mode']) == 0o600 and record.get('links') == 1)
    byte_match = False
    expected = public_input_bytes(claim['specification']['public_input'])
    if private(restored) and restored['bytes'] == len(expected):
        path = root/'work/payload/restored.pdf'
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(descriptor)
            if (before.st_dev, before.st_ino) != (restored['device'], restored['inode']):
                raise ValueError('isolated restored public file changed before comparison')
            byte_match = os.pread(descriptor, len(expected)+1, 0) == expected
            if file_identity(os.fstat(descriptor)) != file_identity(before) or file_identity(path.lstat()) != file_identity(before):
                raise ValueError('isolated restored public file changed during comparison')
        finally:
            os.close(descriptor)
    return {'runtime-unchanged': True, 'input-unchanged': True,
            'missing-output-absent': payload+'missing.out' not in records,
            'cipher-private': private(cipher),
            'cipher-nonempty-and-distinct': private(cipher) and 64 < cipher['bytes'] <= 8*1024*1024 and cipher['sha256'] != BITCOIN['sha256'],
            'restored-private': private(restored), 'restored-byte-match': byte_match,
            'staging-absent': not any(path.startswith(payload+'.lurker-file-') for path in records),
            'private-services-absent': True}


def run_file_case(journal, claim):
    case = journal/'runs/file-case'
    if os.path.lexists(case):
        result = root_record(root_path(case, True)/'result.json')
        owner = root_record(case/'intent.json')
        if (result['transaction'] != claim['transaction'] or result['lock'] != claim['lock']
                or owner['transaction'] != claim['transaction'] or owner['lock'] != claim['lock']
                or result['supervisor'] != owner['supervisor']):
            raise ValueError('isolated file case result changed its original owner')
        return result
    prepared = inspect_prepared(journal, claim)
    if (claim['specification'].get('schema') != 3 or (journal/'runs').exists()
            or (journal/'retire.intent.json').exists() or (journal/'retired.json').exists()):
        raise ValueError('isolated file case requires a fresh public-input transaction')
    runs = root_directory(journal/'runs', 0o700)
    case = root_directory(runs/'file-case', 0o700)
    supervisor = startup_process(startup_query(case), os.getpid())
    owner = {'schema': 1, 'kind': 'file-case', 'transaction': claim['transaction'], 'lock': claim['lock'],
             'supervisor': supervisor, 'specification_sha256': prepared['specification_sha256']}
    save_record(case/'intent.json', owner)
    commands = {}
    try:
        credential = os.urandom(32).hex().encode('ascii')
        for name in FILE_CASE_COMMANDS:
            commands[name] = run_isolated_file_command(journal, claim, name, credential)
        result = {'schema': 1, 'state': 'file-case-terminal', 'transaction': claim['transaction'], 'lock': claim['lock'],
                  'supervisor': supervisor, 'specification_sha256': prepared['specification_sha256'],
                  'commands': commands, 'facts': file_case_facts(journal, claim)}
        save_record(case/'result.json', result)
        return result
    finally:
        save_record(case/'returning.json', {'schema': 1, 'supervisor': supervisor,
                    'commands_returned': list(commands), 'transaction': claim['transaction'], 'lock': claim['lock']})
