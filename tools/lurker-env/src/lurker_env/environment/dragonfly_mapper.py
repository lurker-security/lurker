"""Enable the stock DragonFly device mapper on the current boot."""

from pathlib import Path

from lurker_env.common.dragonfly_mapper import EXPECTED, LOAD, snapshot
from lurker_env.common.records import atomic_json

from .packages import command


def prepare(identity, journal, *, apply):
    before = snapshot(identity)
    if not apply or before == EXPECTED:
        return [], before
    path = Path(journal) / 'dragonfly-device-mapper.json'
    step = {'id': 'dragonfly-device-mapper', 'owner': 'root', 'before': before,
            'requested': EXPECTED, 'status': 'started'}
    atomic_json(path, step)
    result = command([identity.sudo, '-n', '--', '/bin/sh', '-c', LOAD, 'lurker-lab-dragonfly-mapper'],
                     check=False, timeout=60)
    observed = snapshot(identity)
    step.update(status='ready' if observed == EXPECTED else 'blocked', observed=observed,
                exit=result.returncode, diagnostic=result.stderr[-2000:])
    atomic_json(path, step)
    return ([step] if observed != before else []), observed
