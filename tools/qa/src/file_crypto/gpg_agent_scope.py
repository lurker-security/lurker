"""Persistent command-mode parent of one native GnuPG agent child."""

import hashlib
import os
from pathlib import Path
import sys
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json, read_json
from .gpg_agent_paths import verify_directories
from .gpg_agent_protocol import AgentConnection, socket_identity
from lurker_lab.common.commands import utc_now
from lurker_lab.suites.schema import timestamp


def identity(pid):
    signature = process_identity(pid, 'UTC')
    # NetBSD ps can print "-" before a new process has a visible start time.
    return {'pid': pid, 'signature': '' if signature == '-' else signature, 'signature_tz': 'UTC'}


def sockets_absent(namespace):
    directory = Path(namespace['directory'])
    if not verify_directories(namespace):
        return False
    return not any(path.name.startswith('S.gpg-agent') for path in directory.iterdir())


def serve(root, expected_digest):
    root = Path(root)
    raw = (root / 'intent.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError('agent scope intent changed before native startup')
    intent = read_json(root / 'intent.json')
    accepted = intent['accepted_agent_exits']
    if accepted not in ([0], [0, 2]) or any(type(value) is not int for value in accepted):
        raise ValueError('agent exit policy differs from an admitted native profile')
    namespace = intent['namespace']
    def stage(name):
        atomic_json(root / 'startup-stage.json', {'schema': 1, 'stage': name})
    stage('parent-identity')
    supervisor = identity(os.getpid())
    start_limit = time.monotonic() + max(0, (timestamp(intent['startup_deadline']) - utc_now()).total_seconds())
    while not (root / 'launcher.json').exists() and time.monotonic() < start_limit:
        time.sleep(0.01)
    if not supervisor['signature'] or read_json(root / 'launcher.json') != supervisor or not verify_directories(namespace):
        raise ValueError('agent command-mode parent identity differs from launch')
    stage('socket-identity')
    socket_record = socket_identity(namespace['path'])
    remaining = start_limit - time.monotonic()
    if remaining <= 0:
        raise ValueError('agent startup deadline passed before identity discovery')
    stage('socket-connect')
    connection = AgentConnection(namespace['path'], socket_record, timeout=min(5, remaining), peer_pid=os.getpid())
    try:
        stage('agent-query')
        pid = connection.verify()
        # In native --daemon COMMAND mode, the original process execs this
        # supervisor and the agent remains its direct child. A PID reply alone
        # never authorizes shutdown.
        stage('child-ownership')
        # WNOHANG supplies no child status when its returned PID is zero.
        if os.waitpid(pid, os.WNOHANG)[0] != 0:
            raise ValueError('agent exited before native child ownership proof')
    finally:
        connection.close()
    stage('child-birth')
    agent = identity(pid)
    if not agent['signature']:
        raise ValueError('agent child birth identity unavailable')
    ready = {'schema': 1, 'intent_sha256': expected_digest, 'ready': True, 'supervisor': supervisor,
             'agent': agent, 'socket': socket_record}
    atomic_json(root / 'ready.json', ready)
    status, attempted = None, False

    def observe_child():
        nonlocal status
        if status is None:
            child, observed = os.waitpid(pid, os.WNOHANG)
            if child:
                status = os.waitstatus_to_exitcode(observed)
                atomic_json(root / 'agent-exit.json', {'schema': 1, 'agent': agent, 'exit': status})

    while True:
        observe_child()
        if (root / 'close.request.json').exists() and not attempted:
            attempted = True
            acknowledged, problem = False, None
            connection = None
            try:
                if read_json(root / 'close.request.json') != {'schema': 1, 'intent_sha256': expected_digest}:
                    raise ValueError('agent close request differs from its immutable intent')
                if status is None:
                    if identity(pid) != agent or not verify_directories(namespace):
                        raise ValueError('agent ownership changed before close')
                    connection = AgentConnection(namespace['path'], socket_record, pid, peer_pid=os.getpid())
                    connection.verify()
                    observe_child()
                    if status is not None or identity(pid) != agent or not verify_directories(namespace):
                        raise ValueError('agent ownership changed after the close query')
                    atomic_json(root / 'shutdown-intent.json', {'schema': 1, 'agent': agent, 'socket': socket_record})
                    acknowledged = connection.shutdown()
                else:
                    problem = 'agent-exited-before-close-request'
            except (OSError, ValueError, ChildProcessError, AttributeError):
                problem = 'agent-close-ownership-or-protocol-unresolved'
            finally:
                if connection is not None:
                    connection.close()
            deadline = time.monotonic() + intent['close_seconds']
            while status is None and time.monotonic() < deadline:
                observe_child()
                if status is None:
                    time.sleep(0.05)
            # agent_exit(0) returns 2 after earlier logged request errors.
            # Only a policy frozen before launch can admit that native status.
            clean = acknowledged and status in accepted and sockets_absent(namespace)
            result = ready | {'clean': clean, 'acknowledged': acknowledged, 'agent_exit': status,
                              'problem': problem if problem else None if clean else 'agent-close-incomplete'}
            atomic_json(root / 'close.result.json', result)
            if clean:
                return 0
        if attempted and status is not None:
            # Terminal child evidence permits the supervisor to exit. The failed
            # close observation stays immutable; no KILLAGENT request is repeated.
            return 1
        time.sleep(0.05)


def main():
    root, digest = Path(sys.argv[1]), sys.argv[2]
    try:
        return serve(root, digest)
    except BaseException as error:
        if not (root / 'ready.json').exists():
            kinds = {'OSError', 'ValueError', 'ChildProcessError', 'AttributeError', 'FileNotFoundError', 'TimeoutError'}
            atomic_json(root / 'ready.json', {'schema': 1, 'intent_sha256': digest, 'ready': False,
                                            'problem': 'native-agent-startup-ownership-unresolved',
                                            'error_class': type(error).__name__ if type(error).__name__ in kinds else 'other'})
        # Do not let the native parent-liveness rule terminate an unresolved
        # child. Keep this scope alive until all its original children exit.
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
                if pid:
                    atomic_json(root / 'unresolved-child-exit.json', {'schema': 1, 'pid': pid,
                                                                   'exit': os.waitstatus_to_exitcode(status)})
            except ChildProcessError:
                return 1
            time.sleep(0.1)


if __name__ == '__main__':
    raise SystemExit(main())
