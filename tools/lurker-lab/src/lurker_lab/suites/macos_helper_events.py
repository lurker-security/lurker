"""Verify scoped macOS helper exec and exit events without retaining raw records."""

from dataclasses import dataclass

from .bundles import load_json


@dataclass(frozen=True)
class HelperEvent:
    time: int
    process: tuple[int, int]
    parent: tuple[int, int] | None = None
    status: int | None = None
    desktop_exit: bool = False


def _number(value, minimum):
    if type(value) is not int or value < minimum:
        raise ValueError('invalid Mac helper event number')
    return value


def _identity(token):
    return _number(token['pid'], 1), _number(token['pidversion'], 0)


def _path(process):
    executable = process['executable']
    if executable.get('path_truncated', False) is not False:
        raise ValueError('truncated Mac helper event path')
    return executable['path']


def project_event(line, desktop, helper):
    """Keep only the event fields needed to verify helper ownership and exit."""
    try:
        record = load_json(line)
        if _number(record['schema_version'], 1) != 1:
            raise ValueError('unrecognized Mac helper event schema')
        actor, event = record['process'], record['event']
        when = _number(record['mach_time'], 1)
        if set(event) == {'exec'}:
            target = event['exec']['target']
            if _path(target) == helper:
                if _path(actor) != desktop:
                    raise ValueError('Mac helper execution from another program')
                return HelperEvent(when, _identity(target['audit_token']), _identity(target['parent_audit_token']))
        elif set(event) == {'exit'}:
            path = _path(actor)
            if path in (helper, desktop):
                status = _number(event['exit']['stat'], 0)
                return HelperEvent(when, _identity(actor['audit_token']), status=status, desktop_exit=path == desktop)
        else:
            raise ValueError('unexpected Mac helper event')
    except (KeyError, TypeError, AttributeError, ValueError):
        # JSON parsing exceptions can include the original event text.
        raise ValueError('unusable scoped Mac helper event') from None
    return None


def helper_phase_evidence(events, desktop_pid, phases):
    """Match exact process births and report successful exec/exit pairs by phase."""
    names = set()
    previous_end = 0
    for name, start, end in phases:
        if not name or name in names or not previous_end <= start < end:
            raise ValueError('invalid Mac helper phase order')
        previous_end = end
        names.add(name)
    exits = [event for event in events if event.desktop_exit]
    if (not phases or len(exits) != 1 or exits[0].process[0] != desktop_pid
            or exits[0].status != 0 or exits[0].time < previous_end):
        raise ValueError('missing original Mac desktop exit')
    desktop = exits[0]
    starts, finishes = {}, {}
    for event in events:
        if event.desktop_exit:
            continue
        if event.parent is not None and event.parent != desktop.process:
            raise ValueError('Mac helper has a different parent process')
        destination = starts if event.parent is not None else finishes
        if event.process in destination:
            raise ValueError('duplicate Mac helper process event')
        destination[event.process] = event
    if len(starts) > 64 or starts.keys() != finishes.keys():
        raise ValueError('incomplete Mac helper process observation')
    for process, event in starts.items():
        finish = finishes[process]
        if finish.status != 0 or not event.time <= finish.time <= desktop.time:
            raise ValueError('Mac helper did not exit successfully before the desktop')
    results = []
    for name, start, end in phases:
        count = sum(start <= event.time < end for event in starts.values())
        if not 1 <= count <= 16:
            raise ValueError('Mac helper phase has an invalid execution count')
        results.append({'name': name, 'executions': count})
    return {'phases': results, 'helper_processes_exited': len(finishes)}
