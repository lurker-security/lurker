"""Installed E11 dependency absence, embedded age recovery, and owned cleanup."""

import hashlib
import json
import os
from pathlib import Path
import pwd

from lurker_lab.common.records import sha256_file
from .age_passphrase import file_observation
from lurker_lab.suites.packages.elf_runtime import SYSTEMS
from .file_dependencies_recipe import FILE_DEPENDENCY_FACTS, file_dependencies_recipe
from .file_discovery import runtime_candidates
from lurker_lab.suites.packages.installed import installed_candidate, installed_under_lock
from lurker_lab.suites.packages.installed_files import observe_files
from .isolation_authority import administrator_python
from .isolation_commands import DEPENDENCY_DIAGNOSTICS
from .isolation_input import public_input_packet
from .isolation_loader import IsolationLoaderQuery
from .isolation_runtime import freeze_file_root
from .isolation_transaction import FileIsolationTransaction
from lurker_lab.suites.macos.macos_file_dependencies import macos_file_dependencies


def isolated_terminal_valid(command, whole, prepared, name, uid, gid):
    if not isinstance(command, dict):
        return False
    observation, terminal = command.get('observation', {}), command.get('terminal', {})
    proof, process = command.get('preexec', {}), command.get('process', {})
    parent = whole.get('supervisor', {})
    tree = prepared.get('tree', [])
    root = tree[0] if isinstance(tree, list) and tree and isinstance(tree[0], dict) else {}
    if not all(isinstance(value, dict) for value in (observation, terminal, proof, process, parent)):
        return False
    pid = process.get('pid')
    return (command.get('command') == name and command.get('transaction') == whole.get('transaction')
            and command.get('lock') == whole.get('lock') and command.get('supervisor') == whole.get('supervisor')
            and type(parent.get('pid')) is int and parent['pid'] > 0
            and isinstance(parent.get('signature'), str) and 1 <= len(parent['signature']) <= 128 and parent.get('signature_tz') == 'UTC'
            and type(pid) is int and pid > 0 and isinstance(process.get('signature'), str) and 1 <= len(process['signature']) <= 128
            and process.get('signature_tz') == 'UTC' and proof.get('pid') == pid and type(proof.get('schema')) is int and proof['schema'] == 1
            and type(proof.get('uid')) is int and proof['uid'] == uid and type(proof.get('gid')) is int and proof['gid'] == gid
            and proof.get('groups') in ([], [gid]) and all(type(value) is int for value in proof['groups'])
            and proof.get('supplementary_groups') == [] and proof.get('administrator_removed') is True
            and proof.get('exec_descriptors') == [0, 1, 2] and all(type(value) is int for value in proof['exec_descriptors'])
            and proof.get('terminal') is True and proof.get('cwd') == '/work'
            and type(root.get('device')) is int and type(root.get('inode')) is int
            and proof.get('root') == {key: root[key] for key in ('device', 'inode')}
            and type(observation.get('schema')) is int and observation['schema'] == 1
            and observation.get('pid') == pid and observation.get('protocol_valid') is True
            and observation.get('protocol_error') is None and observation.get('retained') is False
            and observation.get('output_policy') == 'withhold'
            and type(observation.get('prompts')) is int
            and observation['prompts'] == {'backend-version': 0, 'missing-backend': 2, 'age-encrypt': 2, 'age-decrypt': 1}[name]
            and type(observation.get('exit')) is int and terminal.get('pid') == pid
            and type(terminal.get('schema')) is int and terminal['schema'] == 1
            and terminal.get('retained') is False and type(terminal.get('exit')) is int and terminal['exit'] == observation['exit'])


def file_dependencies(case, inputs, identity, state, fixture, lock):
    parameters = case.recipe['parameters']
    missing, retained = parameters['missing_backend'], parameters['retained_backend']
    mac = case.recipe['host'] == 'macos'
    if (mac != (identity.system == 'Darwin') or missing not in DEPENDENCY_DIAGNOSTICS
            or retained != ('openssl' if missing == 'gnupg' else 'gnupg')
            or case.recipe['key'].split('/')[2] != missing
            or parameters['dependency_diagnostic'] != DEPENDENCY_DIAGNOSTICS[missing]
            or parameters['negative_tests_permitted'] is not True):
        raise ValueError('dependency-isolation recipe differs from its frozen variant or platform')
    if (identity.system not in SYSTEMS | {'Darwin'} or os.geteuid() == 0 or not inputs.tools.get('python')
            or not inputs.tools.get('gpg' if retained == 'gnupg' else retained)):
        case.block('setup', {'capability': 'login-user-retained-'+retained, 'available': False})
    if lock.get('uid') != os.getuid() or lock.get('host_id') != case.recipe['host'] or identity.uid != os.getuid():
        raise ValueError('dependency-isolation worker differs from its original login owner')
    if mac:
        expected = file_dependencies_recipe('macos', missing)
        if (identity.host_id != 'macos' or os.geteuid() != identity.uid or case.recipe['key'] != expected['key']
                or state['installed'].get('layout') != 'macos' or not installed_under_lock(state, lock)
                or parameters['io_profile'] != 'macos-sandbox'
                or parameters['private_diagnostics'] != expected['parameters']['private_diagnostics']):
            raise ValueError('The Mac E11 case requires the frozen login-user sandbox profile')
    else:
        if parameters['root_schema'] != 3 or parameters['io_profile'] != 'file':
            raise ValueError('The native E11 case requires the frozen file root profile')
        try:
            python = administrator_python(identity.system)
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': 'native-administrator-python', 'error_type': type(error).__name__})
    binary = installed_candidate(case, state)
    fixture, expected = Path(fixture), parameters['input']
    if not fixture.is_file():
        case.block('setup', {'capability': 'pinned-bitcoin-pdf', 'available': False})
    observed = file_observation(fixture)
    case.add_evidence('pinned-input', observed)
    case.check('pinned-input-match', observed.get('regular') is True and observed.get('bytes') == expected['bytes']
               and observed.get('sha256') == expected['sha256'])
    if mac:
        return macos_file_dependencies(case, inputs, state, fixture, binary)
    try:
        packet = public_input_packet(fixture.read_bytes())
        query = IsolationLoaderQuery(case)
        specification = freeze_file_root(binary, state['installed'], inputs.tools['gpg' if retained == 'gnupg' else retained],
                                          identity.system, identity.uid, missing, packet, query)
    except (OSError, ValueError, RuntimeError) as error:
        case.add_evidence('isolation-runtime-refused', {'error_type': type(error).__name__})
        case.check('isolation-prepared', False, failure_reason='timeout' if isinstance(error, TimeoutError) else 'assertion')
    spec_sha = hashlib.sha256(json.dumps(specification, sort_keys=True).encode()).hexdigest()
    cli = next(record for record in specification['files'] if record['path'] == binary)
    case.add_evidence('isolation-runtime', specification)
    transaction = FileIsolationTransaction(case, inputs, identity, state, lock, python)
    case.cleanup = 'unknown'

    def actions(case, prepared, valid):
        public = prepared.get('public_input', {})
        public = public if isinstance(public, dict) else {}
        case.check('isolation-prepared', valid and prepared.get('state') == 'prepared-unstarted'
                   and prepared.get('root') == transaction.resource['path']+'/root'
                   and prepared.get('specification_sha256') == spec_sha and bool(prepared.get('tree'))
                   and public.get('bytes') == expected['bytes'] and public.get('sha256') == expected['sha256']
                   and public.get('uid') == identity.uid and public.get('mode') == 0o600)
        absent, present = prepared.get('missing', {}), prepared.get('present', {})
        absent, present = (value if isinstance(value, dict) else {} for value in (absent, present))
        paths = [record['path'] for record in specification['files']]
        case.check('missing-backend-absent', absent.get('backend') == missing and absent.get('absent') is True
                   and absent.get('present') == [] and absent.get('search_path') == specification['search_path']
                   and absent.get('candidates') == runtime_candidates(missing, specification['search_path'], paths))
        candidates = runtime_candidates(retained, specification['search_path'], paths)
        copied_retained = sorted(set(paths).intersection(candidates))
        present_paths = present.get('present', [])
        case.check('retained-backend-present', present.get('backend') == retained and present.get('absent') is False
                   and bool(copied_retained) and isinstance(present_paths, list) and all(isinstance(path, str) for path in present_paths)
                   and sorted(present_paths) == copied_retained
                   and present.get('candidates') == candidates and present.get('search_path') == specification['search_path'])
        copies = prepared.get('copies', [])
        copies = [record for record in copies if isinstance(record, dict) and record.get('path') == binary] if isinstance(copies, list) else []
        case.check('copied-cli-match', len(copies) == 1 and copies[0].get('sha256') == cli['sha256']
                   and copies[0].get('bytes') == cli['identity']['bytes'] and type(copies[0].get('uid')) is int
                   and copies[0]['uid'] == 0 and copies[0].get('mode') == 0o755)
        if hasattr(type(case), 'request'):
            result, valid, case.retained = case.request('isolated-commands')
        else:
            _, result, valid = transaction.execute()
        commands = result.get('commands', {})
        complete = (valid and result.get('state') == 'file-case-terminal' and result.get('specification_sha256') == spec_sha
                    and isinstance(commands, dict) and set(commands) == {'backend-version', 'missing-backend', 'age-encrypt', 'age-decrypt'})
        gid = pwd.getpwuid(identity.uid).pw_gid
        for name in ('backend-version', 'missing-backend', 'age-encrypt', 'age-decrypt'):
            command = commands.get(name, {}) if isinstance(commands, dict) else {}
            observation = command.get('observation', {}) if isinstance(command, dict) else {}
            observation = observation if isinstance(observation, dict) else {}
            case.check(name+'-terminal-protocol', complete and isolated_terminal_valid(command, result, prepared, name, identity.uid, gid),
                       failure_reason='timeout' if observation.get('protocol_error') == 'deadline' else 'assertion')
            case.check(name+'-exit', observation.get('exit'))
            if name in {'backend-version', 'missing-backend'}:
                identifier = 'backend-version' if name == 'backend-version' else 'dependency'
                diagnostics = observation.get('diagnostics', {})
                case.check(name+'-diagnostic', isinstance(diagnostics, dict) and diagnostics.get(identifier) is True)
        facts = result.get('facts', {})
        for name in FILE_DEPENDENCY_FACTS:
            case.check(name, isinstance(facts, dict) and facts.get(name) is True)
        try:
            source = observe_files(state['installed']['files'], layout=state['installed'].get('layout', 'linux'))
            fixture_unchanged = sha256_file(fixture) == expected['sha256']
        except (OSError, ValueError) as error:
            source, fixture_unchanged = {'bytes_match': False, 'admin_owned': False, 'error_type': type(error).__name__}, False
        case.add_evidence('installed-source-post', source)
        case.check('installed-source-unchanged', source['bytes_match'] and source['admin_owned'] and fixture_unchanged)

    try:
        if 'resources' in vars(case):
            case.resources.run_isolated(transaction, specification, actions)
        else:
            _, prepared, valid = transaction.prepare(specification)
            actions(case, prepared, valid)
    finally:
        cleanup = transaction.cleanup()
    case.check('cleanup-complete', cleanup['clean'])
