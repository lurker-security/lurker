"""Verify the original Linux terminal processes before cleanup."""

from pathlib import Path


def stopped_create(result, claim, resources, job):
    """Match a failed CLI create with one unconfirmed login formatter."""
    pending, = result['loop_proof_processes']
    operation = str(job / 'create')
    expected = [dict(item, kind=kind, reason='protocol', operation=operation) for kind, item in (
        ('terminal-guardian', result['guardian']), ('process', result['process']), ('native-loop-proof', pending))]
    expected.append(dict(kind='installed-storage-fixture', reason='protocol', operation=str(job),
                         transaction=claim['transaction']))
    if (resources != expected or claim['source'] is not None or claim.get('luks_format') or claim.get('filesystem')
            or result['argv'] != ['/usr/lib/lurker/bin/lurker', 'create', claim['image'], '--size=512MiB']
            or result['log'] != str(job / 'create/observed.log') or result['retained'] is not True
            or result['status'] != 'protocol-error' or result['protocol_valid'] is not False
            or result['protocol_error'] != 'incomplete-prompt-sequence' or result['prompts'] != 2
            or result['terminal_eof'] is not True or type(result['exit']) is not int or result['exit'] != 1
            or result['lease_retirement'] != dict(required=True, complete=False, observation=None)
            or pending['role'] != 'format' or pending['original_absence'] != 'unconfirmed'
            or pending['authority'] != 'proc-start-ticks' or pending['boot'] != claim['lock']['boot']):
        raise ValueError('The failed terminal does not identify one stopped formatter')
    return dict(result=result, owner=claim['lock'])


def confirm_terminal_exit(work, terminal):
    """Check the private launch records and original process births without sending signals."""
    from lurker_lab.common.records import bounded_regular_file, load_json
    from lurker_lab.suites.linux.linux_process_identity import linux_original_process_absence
    from lurker_lab.suites.resources import directory_id

    result, owner = terminal['result'], terminal['owner']
    action = Path(result['log']).parent.name
    if action not in ('open-append', 'open-verify', 'create'):
        raise ValueError('Unexpected terminal action')
    folder = work / action
    directory_id(folder)

    def read(name):
        return load_json(bounded_regular_file(folder / (name + '.json'), 1024 * 1024))

    intent = read('intent')
    context = intent['storage_context']
    recorded = read('result')
    if (result['log'] != str(folder / 'observed.log') or intent['managed'] is not True
            or intent['argv'] != result['argv'] or intent['cwd'] != str(work)
            or context['lock'] != owner or context['image'] != result['argv'][-2] or context['action'] != action
            or read('observation') != result or read('child') != result['process'] or read('guardian') != result['guardian']
            or recorded['log'] != str(folder / 'terminal.log') or recorded | dict(argv=intent['argv'], log=result['log']) != result):
        raise ValueError('The original terminal records changed')
    helper, = result['loop_proof_processes']
    processes = [(helper['pid'], helper['original_start_ticks'])]
    children = [result['process']]
    if action != 'create':
        proof = load_json(bounded_regular_file(folder / 'loop-proof-2' / 'stdout', 16384))
        lease = proof['lease']
        if (context['source'] != terminal['source'] or proof['source'] != terminal['source']
                or proof['loop'] != terminal['loop'] or proof['image'] != context['image']
                or lease['helper']['pid'] != helper['pid'] or lease['helper']['start_ticks'] != helper['original_start_ticks']
                or lease['client']['pid'] != result['process']['pid'] or lease['client']['session'] != result['process']['pid']
                or lease['client']['ppid'] != result['guardian']['pid'] or proof['boot'] != owner['boot']):
            raise ValueError('The original open proof changed')
        if terminal['release']:
            end = read('eventual')
            if end['process'] != result['process'] or end['exit'] != result['exit']:
                raise ValueError('The original terminal is unresolved')
    # The guardian holds the PTY until the password reader exits.
    if action == 'create' or terminal['release']:
        children.append(result['guardian'])
    for child in children:
        family, boot, ticks = child['signature'].split(':')
        if family != 'linux' or boot != owner['boot'] or str(int(ticks)) != ticks:
            raise ValueError('The original process signature changed')
        processes.append((child['pid'], int(ticks)))
    for pid, ticks in processes:
        birth = dict(system='Linux', birth_authority='proc-start-ticks', boot=owner['boot'], pid=pid, start_ticks=ticks)
        if linux_original_process_absence(birth)['original_absent'] is not True:
            raise ValueError('An original process is still present')
    return folder
