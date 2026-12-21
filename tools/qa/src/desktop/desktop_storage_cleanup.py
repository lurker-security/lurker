"""Retire a certain closed S06 fixture; an uncertain GUI action is never replayed."""

from pathlib import Path

from lurker_lab.suites.storage.storage_inventory import capture_storage, restored


def cleanup_desktop_storage(case, inputs, identity, environment, fixture, before, desktop_closed):
    case.guard()
    if (case.recipe.get('operation') != 'desktop-storage' or case.recipe.get('cleanup') != 'release-desktop-and-owned-storage'
            or case.status not in {'PASS', 'FAIL'} or getattr(case, '_desktop_storage_cleanup_started', False)):
        raise ValueError('desktop storage cleanup requires its one original declared case')
    case._desktop_storage_cleanup_started = True
    facts = {'schema': 1, 'desktop_closed': desktop_closed is True, 'retired': False,
             'inventory_restored': False, 'clean': False, 'first_failure_preserved': True}
    case.cleanup = 'unknown'
    try:
        if not desktop_closed or case.retained or fixture.uncertain:
            raise ValueError('original desktop or native operation remains uncertain')
        if fixture.state['status'] == 'open':
            # Observe a late original close only. Never issue a replacement UI,
            # CLI, or helper action after an input command failed or timed out.
            phase = ('write', 'append', 'verify')[fixture.state['next_phase']]
            fixture.call('observe-close-' + phase, cleanup=True)
        action = 'retire'
        if fixture.state['status'] == 'closed':
            fixture.call('verify-closed', cleanup=True)
        elif fixture.state['status'] != 'prepared':
            raise ValueError('The original desktop storage is unresolved.')
        else:
            entries = list(Path(fixture.claim['source_parent']).iterdir())
            if entries:
                if (case.status != 'FAIL' or identity.system != 'Linux' or case.recipe['id'] != 'S06'
                        or len(entries) != 1 or not entries[0].name.startswith('.lurker-vault-')):
                    raise ValueError('The unbound desktop source must be retained.')
                action = 'preserve-stage'
        retired = fixture.call(action, cleanup=True)
        facts['retired'] = retired['state']['status'] == 'retired' and not fixture.uncertain
        _, after = capture_storage(case, inputs, identity, environment, 'storage-after', cleanup=True)
        facts['inventory_restored'] = restored(identity.system, before, after)
        facts['clean'] = facts['retired'] and facts['inventory_restored'] and not case.retained
    except (OSError, ValueError, KeyError, TypeError, IndexError, RuntimeError) as error:
        facts['error_type'] = type(error).__name__
    case.cleanup = 'clean' if facts['clean'] else 'retained'
    if not facts['clean']:
        case.retained.append({'kind': 'desktop-storage-fixture', 'transaction': fixture.transaction,
                              'operation': str(case.work), 'reason': 'protocol'})
    case.add_evidence('desktop-storage-cleanup', facts)
    return facts
