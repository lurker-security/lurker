"""Release a closed S06 file after the OpenBSD input deadline."""

import hashlib

from ..packages.retained_host import run
from .openbsd_storage_fixture import administrator_openbsd_fixture_source


def desktop_inputs(target, case, work, evidence):
    transaction = hashlib.sha256((target.sha + '/' + case['key']).encode()).hexdigest()[:32]
    resources = evidence('S06', 'retained-resources')['resources']
    original = evidence('S06', 'storage-fixture-6-observe-close-append-observation')
    trace = evidence('S06', 'failed-helper-execution')
    desktop = evidence('S06', 'desktop-input')
    processes = desktop['retained']
    before = evidence('S06', 'storage-before')
    if (case['key'] != 'openbsd/S06/softraid/ufs2/container/file/mixed/desktop/passphrase/aes/x11-default'
            or case['steps'][-1]['id'] != 'open-verify-input-completed' or case['steps'][-1]['status'] != 'FAIL'
            or any(s['status'] != 'PASS' for s in case['steps'][:-1])
            or resources != [dict(kind='desktop-storage-fixture', transaction=transaction,
                                  operation=str(work), reason='protocol')]
            or before['valid'] is not True or desktop['status'] != 'failed'
            or desktop['reason'] != 'desktop-input-deadline' or trace['trace_retired'] is not True
            or original['claim']['transaction'] != transaction or original['claim']['lock'] != target.owner
            or original['claim']['source'] is None or original['state']['sequence'] != 6
            or [p['role'] for p in processes] != ['server', 'desktop', 'desktop-input']
            or any(p not in desktop['processes'] or type(p['pid']) is not int or p['pid'] <= 1
                   or p['signature_tz'] != 'UTC' or not p['signature'] or p['signature'] == '-' for p in processes)):
        raise ValueError('The retained desktop deadline or storage owner changed.')
    verify_closed(original, original, 'closed')
    return before, original, [p['pid'] for p in processes]


def verify_closed(original, current, status):
    state = current['state']
    release = state.get('release', {})
    expected = original['state'] | dict(status=status, sequence=state['sequence'], release=release)
    if (current['claim'] != original['claim'] or state != expected or state['current_chain'] is not None
            or state['pending_action'] is not None or state['next_phase'] != 2
            or any(release.get(key) != 0 for key in ('kernel_vnodes', 'kernel_softraid', 'process_references'))):
        raise ValueError('The original OpenBSD file is not free of active references.')


def retire_desktop(target, python, original):
    program = administrator_openbsd_fixture_source()

    def action(name):
        packet = dict(schema=1, transaction=original['claim']['transaction'], lock=target.owner, action=name)
        return run(target, python, program, packet, admin=True, timeout=300)

    current = action('inspect')
    if current['state']['status'] != 'retired':
        verify_closed(original, current, 'closed')
        verify_closed(original, action('verify-closed'), 'closed')
        current = action('retire')
    verify_closed(original, current, 'retired')
