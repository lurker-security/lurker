"""Reconcile a late E09 refusal without repeating the command or amending its verdict."""

import re

from ..file_crypto.file_output import NO_TERMINAL


def late_refusal(target, case, work, evidence, package):
    grant, = target.grants
    recipe = target.recipes[grant['recipe_sha256']]
    label = 'decrypt-refuse-existing'
    observed = evidence('E09', label + '-terminal')
    payload = work / 'payload'
    argv = [target.request['python'], '-I', '-S', '-B', '-c', NO_TERMINAL, '/usr/lib/lurker/bin/lurker',
            'decrypt', '--method', 'openssl', '--key-file', str(payload / 'refusal.key'),
            str(payload / label / 'input'), str(payload / label / 'output')]
    resources = [dict(observed[role], kind=kind, reason='timeout', operation=str(work / label))
                 for role, kind in (('guardian', 'terminal-guardian'), ('process', 'process'))]
    error = evidence('E09', 'script-error')
    python = evidence('B05', 'package-install-command')['argv'][2]
    if (case['key'] != 'archlinux/E09/openssl/none/none/file/login-user/cli/passphrase/none/default'
            or grant['key'] != case['key'] or recipe['operation'] != 'file-output'
            or recipe['cleanup'] != 'private-files-removed' or case['artifact_sha256'] != package['sha256']
            or not re.fullmatch(r'/usr/bin/python3\.[0-9]+', python)
            or case['reason'] != 'script-error' or case['cleanup'] != 'unknown'
            or case['steps'][-1]['id'] != label + '-fixtures-ready' or any(s['status'] != 'PASS' for s in case['steps'])
            or error['type'] != 'ObserverError' or error['next_assertion'] != label + '-terminal-protocol'
            or observed['status'] != 'observer-timeout' or observed['exit'] is not None or observed['retained'] is not True
            or observed['protocol_error'] != 'guardian-observation-unavailable' or observed['protocol_valid'] is not False
            or observed['argv'] != argv or observed['log'] != str(work / label / 'observed.log')
            or observed['output_policy'] != 'withhold' or observed['guardian']['pid'] == observed['process']['pid']
            or evidence('E09', 'retained-resources')['resources'] != resources
            or evidence('E09', 'private-file-cleanup') != dict(clean=False, problem='unresolved-ownership', trees={})
            or evidence('B06', 'package-probe-observation')['candidate_processes'] != []):
        raise ValueError('The retained file command differs from the interrupted OpenSSL refusal.')
    return python, dict(action='late-refusal', observed=observed, boot=target.owner['boot'],
                        tools_sha256=target.request['tools_sha256'],
                        diagnostics=recipe['parameters']['private_diagnostics'][label])


def confirm_refusal(work, terminal):
    """Run twice, under the original lock, before restoration and private file release."""
    from lurker_lab.common.records import bounded_regular_file, load_json
    from lurker_lab.suites.interfaces.terminal_worker import WITHHELD_LOG
    from lurker_lab.suites.linux.linux_process_identity import linux_original_process_absence
    from lurker_lab.suites.resources import directory_id
    from lurker_lab.suites.schema import timestamp

    folder = work / 'decrypt-refuse-existing'
    directory_id(folder)

    def read(name):
        return load_json(bounded_regular_file(folder / (name + '.json'), 1024 * 1024))

    observed = terminal['observed']
    intent, result = read('intent'), read('result')
    if (read('observation') != observed or intent['managed'] is not True or intent['cwd'] != str(work)
            or intent['argv'] != observed['argv'] or intent['prompts'] != [] or intent['credentials'] != 'none'
            or intent['tools_sha256'] != terminal['tools_sha256'] or intent['diagnostics'] != terminal['diagnostics']
            or intent['started'] != observed['started'] or intent['deadline'] != observed['deadline']
            or intent['output_policy'] != 'withhold' or read('launcher') != observed['guardian']
            or result['schema'] != 1 or result['deadline'] != intent['deadline'] or result['status'] != 'completed'
            or type(result['exit']) is not int or result['exit'] != 1 or result['retained'] is not False
            or result['protocol_valid'] is not True or result['protocol_error'] is not None
            or result['terminal_eof'] is not True or result['prompts'] != 0 or result['output_policy'] != 'withhold'
            or result['diagnostics'] != dict(refusal=True, prompt=False, signal=False)
            or result['log'] != str(folder / 'terminal.log')
            or any(bounded_regular_file(folder / name, 1024) != WITHHELD_LOG for name in ('terminal.log', 'observed.log'))
            or not timestamp(intent['started']) <= timestamp(result['started']) <= timestamp(result['ended'])
            <= timestamp(intent['deadline']) <= timestamp(observed['ended'])):
        raise ValueError('The original refusal has no matching on-time completion.')
    for role, name in (('guardian', 'guardian'), ('process', 'child')):
        original = observed[role]
        family, boot, ticks = original['signature'].split(':')
        if (read(name) != original or result[role] != original or family != 'linux'
                or boot != terminal['boot'] or str(int(ticks)) != ticks):
            raise ValueError('The terminal process identity changed.')
        birth = dict(system='Linux', birth_authority='proc-start-ticks', pid=original['pid'],
                     start_ticks=int(ticks), boot=boot)
        if linux_original_process_absence(birth)['original_absent'] is not True:
            raise ValueError('An original refusal process is still present.')
    return folder
