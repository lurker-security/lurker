"""Fixed root execution-watch protocol; native output contains metadata only."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_exec_watch import linux_exec_watch_source
from lurker_lab.suites.linux.linux_guard import guard_owner
from lurker_lab.suites.linux.linux_helper_observer_channel import helper_observer_frame, read_helper_observer_initial
from lurker_lab.suites.linux.linux_process_identity import (decode_linux_process_stat, decode_linux_process_status, linux_proc_bytes,
                                     linux_process_boot, linux_process_identity, linux_process_stat, linux_original_process_absence)


def same_exec_process(left, right):
    return ({key: value for key, value in left.items() if key != 'state'} ==
            {key: value for key, value in right.items() if key != 'state'})


def serve_helper_exec(packet, control_fd=0, output_fd=1, activity_type=None):
    from datetime import datetime, timezone
    import os
    import select
    import time
    handles = []
    watch = None
    activity = None
    try:
        if (not isinstance(packet, dict) or set(packet) != {'schema', 'request', 'deadline'}
                or type(packet['schema']) is not int or packet['schema'] != 1
                or not isinstance(packet['deadline'], str) or len(packet['deadline']) > 64
                or not packet['deadline'].endswith('Z')):
            raise ValueError('execution observer initial packet is invalid')
        request = packet['request']
        if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'guardian', 'application', 'helper_sha256'}
                or type(request['schema']) is not int or request['schema'] != 1):
            raise ValueError('execution observer request is invalid')
        owner = guard_owner(request['lock'])
        if int(os.environ.get('SUDO_UID', '-1')) != owner['uid']:
            raise ValueError('execution observer caller differs from the assigned user')
        remaining = (datetime.fromisoformat(packet['deadline']) - datetime.now(timezone.utc)).total_seconds()
        if not 0 < remaining <= 600:
            raise ValueError('execution observer deadline is unavailable')
        deadline = time.monotonic() + remaining
        native = linux_process_identity(os.getpid())
        namespaces = native['namespaces']

        def terminal(descriptor):
            poller = select.poll()
            poller.register(descriptor, select.POLLIN)
            events = poller.poll(0)
            if events and (len(events) != 1 or events[0][0] != descriptor
                           or not events[0][1] & select.POLLIN or events[0][1] & ~(select.POLLIN | select.POLLHUP)):
                raise ValueError('execution observer process handle is unproven')
            return bool(events)

        def bind(original, parent=None):
            if not isinstance(original, dict) or type(original.get('pid')) is not int or original['pid'] <= 1:
                raise ValueError('execution observer process identity is invalid')
            current = linux_process_identity(original['pid'])
            if (not same_exec_process(current, original) or current['uids'] != [owner['uid']] * 4
                    or current['boot'] != owner['boot'] or current['namespaces'] != namespaces
                    or current['state'] in {'Z', 'X', 'x'} or parent is not None and current['ppid'] != parent):
                raise ValueError('execution observer process is not its original caller child')
            descriptor = os.pidfd_open(original['pid'])
            handles.append(descriptor)
            if terminal(descriptor) or not same_exec_process(linux_process_identity(original['pid']), original):
                raise ValueError('execution observer process changed during admission')
            return descriptor

        guardian = request['guardian']
        guardian_fd = bind(guardian)
        ancestor = native
        for _ in range(16):
            if ancestor['pid'] == guardian['pid']:
                if not same_exec_process(ancestor, guardian):
                    raise ValueError('execution observer original ancestor changed')
                break
            ancestor = linux_process_identity(ancestor['ppid'])
        else:
            raise ValueError('execution observer is outside its original caller ancestry')
        application = request['application']
        application_fd = bind(application, guardian['pid'])
        if application['pid'] in {guardian['pid'], native['pid']}:
            raise ValueError('execution observer application is not distinct')
        watch = LinuxExecWatch(EXEC_HELPER_PATH, request['helper_sha256'])
        controls = {}
        unexpected = 0
        begun = False
        activity = activity_type(owner, native, application, terminal, handles) if activity_type is not None else None

        def on_execute(pid):
            nonlocal unexpected
            matches = [value for value in controls.values() if value['process']['pid'] == pid]
            if not matches:
                if activity is not None and begun:
                    activity.record(pid)
                else:
                    unexpected += 1
                return
            value = matches[0]
            if (value['observed'] or terminal(value['fd'])
                    or not same_exec_process(linux_process_identity(pid), value['process'])):
                raise ValueError('execution observer control changed its original kernel identity')
            value['observed'] = True

        helper_observer_frame(output_fd, {'schema': 1, 'state': 'ready', 'observer': native,
            'guardian': guardian, 'application': application, 'deadline': packet['deadline'],
            'helper': {'path': EXEC_HELPER_PATH, 'sha256': watch.sha256, 'file': watch.original}})
        os.set_blocking(control_fd, False)
        pending = bytearray()
        while True:
            if time.monotonic() >= deadline or terminal(guardian_fd):
                raise TimeoutError('execution observer original deadline or caller ended')
            guard_owner(owner)
            watch.poll(on_execute)
            if watch.failure:
                raise ValueError('execution observer native coverage is unproven')
            ready, _, _ = select.select([control_fd, watch.group], [], [], min(0.05, max(0, deadline - time.monotonic())))
            if control_fd not in ready:
                continue
            block = os.read(control_fd, 16385 - len(pending))
            if not block:
                raise ValueError('execution observer control closed before retirement')
            pending.extend(block)
            if len(pending) > 16384:
                raise ValueError('execution observer control exceeds its bound')
            if b'\n' not in pending:
                continue
            frame, _, extra = pending.partition(b'\n')
            if extra:
                raise ValueError('execution observer requires one acknowledged control at a time')
            pending.clear()
            message = load_json(bytes(frame))
            if not isinstance(message, dict) or type(message.get('schema')) is not int or message['schema'] != 1:
                raise ValueError('execution observer control schema is invalid')
            if message.get('action') == 'register' and set(message) == {'schema', 'action', 'role', 'process'}:
                role = message['role']
                if (role not in {'before', 'after'} or role in controls or role == 'before' and (begun or controls)
                        or role == 'after' and (not begun or not terminal(application_fd))):
                    raise ValueError('execution observer control phase is invalid')
                process = message['process']
                if process['pid'] in {guardian['pid'], application['pid'], native['pid'],
                                       *(value['process']['pid'] for value in controls.values())}:
                    raise ValueError('execution observer controls require distinct processes')
                descriptor = bind(process, guardian['pid'])
                controls[role] = {'process': process, 'fd': descriptor, 'observed': False}
                helper_observer_frame(output_fd, {'schema': 1, 'state': 'registered', 'role': role, 'process': process})
            elif message == {'schema': 1, 'action': 'begin'}:
                if begun or set(controls) != {'before'} or not controls['before']['observed'] or not terminal(controls['before']['fd']) or terminal(application_fd):
                    raise ValueError('execution observer first control is incomplete')
                begun = True
                helper_observer_frame(output_fd, {'schema': 1, 'state': 'begun'})
            elif activity is not None and set(message) == {'schema', 'action', 'phase'} and message['action'] == 'phase':
                if not begun or terminal(application_fd):
                    raise ValueError('desktop execution phase requires its original live application')
                activity.advance(message['phase'])
                helper_observer_frame(output_fd, {'schema': 1, 'state': 'phase', 'phase': message['phase']})
            elif message == {'schema': 1, 'action': 'finish'}:
                if (not begun or set(controls) != {'before', 'after'} or not terminal(application_fd)
                        or any(not value['observed'] or not terminal(value['fd']) for value in controls.values())):
                    raise ValueError('execution observer final original processes are not terminal')
                retired = watch.close(on_execute)
                guard_owner(owner)
                activity_proof = {'activity': activity.finish(retired)} if activity is not None else {}
                if unexpected or (activity is None and retired['events'] != 2) or time.monotonic() >= deadline or terminal(guardian_fd):
                    raise ValueError('execution observer saw an unexpected helper invocation')
                helper_observer_frame(output_fd, {'schema': 1, 'state': 'completed', 'observer': native,
                    'application': application, 'controls': {role: value['process'] for role, value in controls.items()},
                    'unexpected_executions': 0, 'retirement': retired, 'resources_closed': True, **activity_proof})
                return 0
            else:
                raise ValueError('execution observer control action is outside its fixed protocol')
    except BaseException as error:
        if watch is not None and watch.group is not None:
            try:
                watch.close()
            except (OSError, ValueError):
                pass
        trace = error.__traceback__
        while trace.tb_next is not None:
            trace = trace.tb_next
        pending = activity.pending() if activity is not None else []
        helper_observer_frame(output_fd, {'schema': 1, 'state': 'refused', 'error_type': type(error).__name__,
            'error': 'original helper execution observation is unproven', 'resources_closed': not pending,
            'failure_site': {'function': trace.tb_frame.f_code.co_name, 'line': trace.tb_lineno},
            **({'pending': pending} if activity is not None else {})})
        return 1
    finally:
        if activity is not None:
            activity.wait()
        for descriptor in handles:
            os.close(descriptor)


def helper_exec_observer_source(helper_path='/usr/lib/lurker/bin/lurker-helper', *, activity_type=None):
    source = 'import json\n' + '\n'.join(inspect.getsource(value) for value in
             (unique_object, reject_constant, load_json, guard_owner, helper_observer_frame, read_helper_observer_initial,
              linux_proc_bytes, decode_linux_process_stat, decode_linux_process_status, linux_process_boot,
              linux_process_stat, linux_process_identity, linux_original_process_absence, same_exec_process))
    source += '\n' + linux_exec_watch_source() + '\nEXEC_HELPER_PATH=' + repr(helper_path) + '\n'
    source += inspect.getsource(serve_helper_exec)
    if activity_type is not None:
        source += '\n' + '\n'.join(inspect.getsource(value) for value in reversed(activity_type.__mro__[:-1]))
    source += '\nraise SystemExit(serve_helper_exec(read_helper_observer_initial(0), activity_type=' + ('None' if activity_type is None else activity_type.__name__) + '))\n'
    if len(source.encode()) >= 128 * 1024:
        raise ValueError('helper execution observer exceeds its source bound')
    return source
