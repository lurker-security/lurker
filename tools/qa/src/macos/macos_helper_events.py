"""Verify scoped macOS helper exec and exit events without retaining raw records."""

from dataclasses import dataclass

from lurker_lab.suites.bundles import load_json


@dataclass(frozen=True)
class HelperEvent:
    time: int
    process: tuple[int, int]
    parent: tuple[int, int] | None = None
    status: int | None = None
    desktop_exit: bool = False
    refresh: bool = False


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


def project_event(line, desktop, helper, controller=None):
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
                if _path(actor) != desktop and not (controller and _path(actor) == controller):
                    raise ValueError('Mac helper execution from another program')
                return HelperEvent(when, _identity(target['audit_token']), _identity(target['parent_audit_token']))
            if _path(actor) == desktop and _path(target) == '/usr/bin/hdiutil':
                return HelperEvent(when, _identity(target['audit_token']),
                                   _identity(target['parent_audit_token']), refresh=True)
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


def closed_helpers(events, desktop_pid, *, after=0):
    """Check process release independently of a completed form action."""
    exits = [event for event in events if event.desktop_exit]
    if (len(exits) != 1 or exits[0].process[0] != desktop_pid
            or exits[0].status != 0 or exits[0].time < after):
        raise ValueError('missing original Mac desktop exit')
    desktop = exits[0]
    starts, finishes = {}, {}
    for event in events:
        if event.desktop_exit or event.refresh:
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
    return desktop, starts, finishes


def helper_phase_evidence(events, desktop_pid, phases, *, refresh=False):
    """Match exact process births and report successful exec/exit pairs by phase."""
    names = set()
    previous_end = 0
    for name, start, end in phases:
        if not name or name in names or not previous_end <= start < end:
            raise ValueError('invalid Mac helper phase order')
        previous_end = end
        names.add(name)
    if not phases:
        raise ValueError('Missing original Mac desktop action.')
    desktop, starts, finishes = closed_helpers(events, desktop_pid, after=previous_end)
    if refresh and not any(e.refresh and e.parent == desktop.process and e.time < phases[0][1] for e in events):
        raise ValueError('Mac desktop startup volume query missing')
    results = []
    for name, start, end in phases:
        selected = [key for key, event in starts.items() if start <= event.time < end]
        count = len(selected)
        if not 1 <= count <= 16:
            raise ValueError('Mac helper phase has an invalid execution count')
        if refresh:
            last = max(finishes[key].time for key in selected)
            if not any(e.refresh and e.parent == desktop.process and last < e.time < end for e in events):
                raise ValueError('Mac desktop did not refresh after its helper exited')
        results.append({'name': name, 'executions': count})
    if sum(item['executions'] for item in results) != len(starts):
        raise ValueError('Mac helper executed outside a desktop action')
    return {'phases': results, 'helper_processes_exited': len(finishes)}


def refusal_evidence(events, desktop_pid, controller_pid, controls):
    """Require both observer controls and zero helper activity during the original desktop."""
    before, after = controls
    # Use kernel time. eslogger can emit records from different processes out of order.
    actions = sorted((event for event in events if not event.refresh), key=lambda event: event.time)
    if len(actions) != 5:
        raise ValueError('missing observer control or unexpected Mac helper action')
    first, first_exit, desktop, second, second_exit = actions
    if (not desktop.desktop_exit or desktop.status != 0 or desktop.process[0] != desktop_pid
            or not first.parent or first.parent[0] != controller_pid or first.parent != second.parent
            or first.process == second.process or first.process[0] != before or second.process[0] != after
            or not first.time < first_exit.time < desktop.time < second.time < second_exit.time
            or any(e.refresh and e.parent != desktop.process for e in events)):
        raise ValueError('Mac observer controls do not bracket the original desktop')
    for start, finish in ((first, first_exit), (second, second_exit)):
        if (start.desktop_exit or finish.desktop_exit or finish.parent or finish.status != 0
                or finish.process != start.process):
            raise ValueError('unproven Mac observer control')
    return {'control_executions': 2, 'control_exits': 2, 'desktop_helper_executions': 0}
