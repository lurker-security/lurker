"""Frozen R01 installed default-vault lifecycle with the fixed SQLite workload."""

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.catalog import assertion
from .mounted_sqlite import sqlite_mount_actions
from lurker_lab.suites.schema import case_key
from .storage_recipe import storage_smoke_recipe


def sqlite_profile_recipe(host):
    if host not in HOST_IDS:
        raise ValueError('installed SQLite lifecycle requires an implemented native storage adapter')
    recipe = storage_smoke_recipe(host, 'S03')
    recipe.update(key=recipe['key'].replace('/S03/', '/R01/', 1), id='R01', suite='regression', operation='sqlite-profile')
    case_key(recipe['key'])
    recipe['parameters'].update(inputs={}, namespace=False, workload='sqlite-wal-full-v1')
    steps, phases = [], set()
    for step in recipe['assertions']:
        name = step['id']
        if name == 'pinned-inputs-match':
            steps.append(assertion('sqlite-runtime-ready'))
        elif name.startswith('namespace-'):
            continue
        elif name.startswith('payload-'):
            phase = name.split('-')[1]
            if phase not in phases:
                phases.add(phase)
                steps.extend(assertion('payload-'+phase+'-'+action) for action in sqlite_mount_actions(phase))
                steps.append(assertion('payload-'+phase+'-source-chain-stable'))
        else:
            steps.append(step)
    recipe['assertions'] = steps
    return recipe
