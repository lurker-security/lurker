"""Observe delayed space reclamation after one verified Cargo target removal."""

import time

from lurker_lab.common.commands import utc_now
from lurker_lab.suites.schema import timestamp


def capacity_after_retirement(observe, retirement, deadline):
    capacity = observe()
    if (capacity['ready'] or not isinstance(retirement, dict) or retirement.get('clean') is not True
            or retirement.get('status') != 'removed'):
        return capacity
    started = time.monotonic()
    end = started + min(10, max(0, (timestamp(deadline) - utc_now()).total_seconds()))
    observations = [capacity]
    while not capacity['ready']:
        remaining = end - time.monotonic()
        if remaining <= 0: break
        time.sleep(min(1, remaining))
        capacity = observe()
        observations.append(capacity)
    return capacity | {'reclamation': {'schema': 1, 'reason': 'verified-source-target-removal',
                                      'duration_ms': max(0, int((time.monotonic() - started) * 1000)),
                                      'observations': observations}}
