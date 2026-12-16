"""Exercise the installed NetBSD CLI against complete native storage snapshots."""

from lurker_lab.suites.bsd.bsd_smoke import capture_native_state
from lurker_lab.suites.freebsd.freebsd_smoke import exercise_cli
from lurker_lab.suites.schema import fields


def validate_state(observed):
    fields(observed, 'schema valid mounts disks modules vnodes cgd')
    if any(not isinstance(observed[name], list) or not observed[name] for name in ('mounts', 'disks', 'modules', 'vnodes', 'cgd')):
        raise ValueError('native NetBSD observer omitted a storage inventory')
    for kind in ('vnodes', 'cgd'):
        for row in observed[kind]:
            fields(row, 'device observation')
            if not isinstance(row['device'], str) or not isinstance(row['observation'], str) or not row['observation'].startswith(row['device']+': '):
                raise ValueError('native NetBSD device observation lost its identity')


def capture_state(case, inputs, identity, environment, label):
    return capture_native_state(case, inputs, identity, environment, label, 'NetBSD', validate_state)


def cli_smoke(case, inputs, identity, state):
    if identity.system != 'NetBSD':
        raise ValueError('this smoke adapter requires native NetBSD observations')
    return exercise_cli(case, inputs, state, lambda current, build, environment, label:
                        capture_state(current, build, identity, environment, label))
