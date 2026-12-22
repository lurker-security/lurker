"""Verify the existing destination and its lease before removing the case files."""

import fcntl
from operator import eq
import os

from ..file_crypto.file_objects import descriptor_snapshot, object_snapshot
from ..interfaces.private_cleanup import cleanup_private_trees


def original_lease_released(target, original, *, same_snapshot=eq):
    descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not same_snapshot(original, descriptor_snapshot(descriptor)):
            return False
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return same_snapshot(original, object_snapshot(target))
    finally:
        os.close(descriptor)


def run_destination(case, scope, target, original, actions, released):
    case.cleanup = 'unknown'
    resources = vars(case).get('resources')
    try:
        if resources:
            resources.run_granted({'destination': str(target), 'original': original}, actions)
        else:
            actions(case)
    finally:
        clean = {'clean': False}
        if not case.retained:
            try:
                if os.listdir(target.parent) == [target.name] and released():
                    clean = resources.release_trees(('payload', 'home', 'tmp')) if resources else cleanup_private_trees(case)
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence('destination-cleanup-error', {'error_type': type(error).__name__})
        case.cleanup = 'clean' if clean['clean'] else 'retained'
        if not clean['clean'] and not case.retained:
            case.retained.append({'kind': scope + '-create-destination', 'operation': str(case.work), 'reason': 'protocol'})
        case.add_evidence('destination-cleanup', clean)
    case.check('cleanup-complete', clean['clean'])
