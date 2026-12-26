"""Record the fixed reboot scope when a site permits no reboot on a host."""

import hashlib

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from .catalog import assertion
from .qualification_scope import reboot_scope_keys


OPERATION = 'guest-reboot-policy'


def unassigned_reboot_recipe(host, key):
    if key not in reboot_scope_keys(host):
        raise ValueError('The reboot policy requires an original native reboot route')
    return {'schema': 1, 'key': key, 'id': key.split('/')[1], 'host': host,
            'suite': 'storage', 'operation': OPERATION,
            'artifact_kind': 'source', 'timeout_seconds': 60, 'requires': [], 'fixture': 'none',
            'privilege': key.split('/')[6], 'phase': 'exercise', 'cleanup': 'policy-no-change',
            'assertions': [assertion('ordered-reboot-lifecycle-completed')],
            'parameters': {'site_reboot_assignment': False}}


def apply_reboot_assignments(catalog, rows, reboot_hosts):
    if reboot_hosts is None:
        return catalog, rows
    assigned = set(reboot_hosts)
    eligible = set(HOST_IDS) - {'macos'}
    if not assigned <= eligible:
        raise ValueError('The site reboot assignment requires a named disposable guest')
    blocked = eligible - assigned
    blocked_keys = {key for host in blocked for key in reboot_scope_keys(host)}
    result = [row for row in rows if row['key'] not in blocked_keys]
    recipes = {row['recipe_sha256']: catalog['recipes'][row['recipe_sha256']] for row in result}
    for key in sorted(blocked_keys):
        recipe = unassigned_reboot_recipe(key.split('/')[0], key)
        stamp = hashlib.sha256(json_bytes(recipe)).hexdigest()
        recipes[stamp] = recipe
        result.append({name: recipe[name] for name in ('key', 'id', 'host', 'suite', 'requires')} |
                      {'recipe_sha256': stamp, 'assertions': [item['id'] for item in recipe['assertions']]})
    return catalog | {'recipes': recipes}, sorted(result, key=lambda row: row['key'])


def guest_reboot_policy(case, identity, allow_reboot):
    expected = unassigned_reboot_recipe(identity.host_id, case.planned['key'])
    if case.recipe['artifact_kind'] == 'none':
        expected['artifact_kind'] = 'none'
    if allow_reboot is not False or case.recipe != expected:
        raise ValueError('The reboot policy requires the original host assignment without a reboot guest')
    case.block('setup', {'capability': 'disposable-reboot-guest', 'policy': 'site-reboot-guest-unassigned'})
