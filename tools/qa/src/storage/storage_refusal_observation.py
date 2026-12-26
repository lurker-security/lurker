"""Observe the original closed ciphertext and native resources after a refusal."""

import os

from lurker_lab.suites.linux.linux_create_policy import no_private_sessions
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from .storage_source_digest import storage_fixture_image_hash


def closed_ciphertext_digest(fixture):
    claim = fixture.claim
    directory = open_mount_directory(claim['source_parent'])
    try:
        if mount_root_metadata(os.fstat(directory)) == claim['source_parent_identity']:
            return storage_fixture_image_hash(directory, claim['source'])
        return None
    finally:
        os.close(directory)


def observe_closed_refusal(case, fixture, result, original, devices, label):
    after, closed = None, False
    try:
        if result['status'] == 'completed' and not case.retained:
            observed = fixture.call('verify-closed')
            release = observed['state']['release']
            closed = (observed['state']['status'] == 'closed' and observed['state']['next_phase'] == 1
                      and all(release.get(name) == 0 for name in (*devices, 'process_references'))
                      and (fixture.identity.system != 'Linux'
                           or no_private_sessions(fixture.claim['image'], fixture.claim['mountpoint'])))
            after = closed_ciphertext_digest(fixture)
    except (OSError, ValueError) as error:
        case.add_evidence(label + '-observation-error', {'error_type': type(error).__name__})
    if not closed or after != original:
        fixture.uncertain = True
    case.add_evidence(label + '-ciphertext', {'before': original, 'after': after, 'closed': closed})
    return closed, after == original
