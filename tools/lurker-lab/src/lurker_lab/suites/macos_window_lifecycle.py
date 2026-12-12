"""Run and reap a single installed desktop within the login user's session."""

import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import platform
import subprocess
import time

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .macos_guard import trusted_path
from .macos_start_text import (
    ScreenCaptureApprovalError, approved_capture_probe, capture_approved, observe_start_text, startup_references,
)
from .macos_window_server import MacWindowServer
from .schema import digest, fields, integer


def window_for(server, child, binary):
    if child.poll() is None and server.executable(child.pid) == binary:
        return server.visible(child.pid)
    return None


def run_desktop(request, root, server, *, workflow=None, environment=None):
    if workflow is not None and (environment is None or 'capture' in request):
        raise ValueError('Mac input requires a private runtime and excludes startup frames')
    check_text = isinstance(request, dict) and 'capture' in request
    fields(request, 'uid binary sha256 capture' if check_text else 'uid binary sha256')
    integer(request['uid'], 1)
    digest(request['sha256'])
    if request['uid'] != os.getuid() or os.getuid() != os.geteuid():
        raise ValueError('Mac desktop requires its original non-root login account')
    root = private_directory(root)
    binary = str(trusted_path(request['binary']))
    if Path(binary).name != 'lurker-desktop' or sha256_file(binary) != request['sha256']:
        raise ValueError('Mac desktop differs from the admitted package binary')
    observed = {'font_readability': 'unverified', 'window': None, 'desktop_exit': None, 'normal_close_sent': False}
    blocked = server.readiness(request['uid'])
    if check_text and not blocked:
        try:
            capture = approved_capture_probe(request['capture'], root.parent / 'window-capture')
            references = startup_references()
            if not server.screen_capture_approved() or not capture_approved(capture):
                blocked = 'screen-recording-approval-unavailable'
            elif not references:
                blocked = 'startup-reference-unavailable'
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            return {'schema': 1, 'status': 'failed', 'reason': 'startup-capture-preflight-failed',
                    'observations': observed, 'cleanup': 'clean', 'retained': []}
    if blocked:
        return {'schema': 1, 'status': 'blocked', 'reason': blocked, 'observations': observed,
                'cleanup': 'clean', 'retained': []}

    child = window = None
    process = {}
    status, reason = 'failed', 'desktop-window-unavailable'
    try:
        output = nullcontext(subprocess.DEVNULL) if workflow is not None else (root / 'desktop.log').open('xb')
        runtime = environment if workflow is not None else os.environ
        with output as private_log:
            child = subprocess.Popen([binary], cwd=root, env=runtime | {'SLINT_BACKEND': 'winit-software'},
                                     stdin=subprocess.DEVNULL, stdout=private_log, stderr=subprocess.STDOUT)
        process = {'pid': child.pid, 'signature': process_identity(child.pid, 'UTC'), 'signature_tz': 'UTC'}
        atomic_json(root / 'desktop-process.json', process)
        observed['process'] = process
        if process['signature']:
            deadline = time.monotonic() + 30
            while child.poll() is None and time.monotonic() < deadline:
                window = window_for(server, child, binary)
                if window:
                    break
                time.sleep(0.2)
            if window:
                time.sleep(0.5)
                if window_for(server, child, binary) == window:
                    observed.update(window=window, software_backend_requested=True)
                    status, reason = 'passed', 'ok'
                    if workflow is not None:
                        if workflow(child, window.copy()) is not True:
                            status, reason = 'failed', 'desktop-input-incomplete'
                    elif check_text:
                        try:
                            text = observe_start_text(capture, root, window, references)
                            if window_for(server, child, binary) != window:
                                raise ValueError('The owned Mac window changed during capture')
                            observed['startup_text'] = text
                            if text['status'] == 'reference-unavailable':
                                status, reason = 'blocked', 'startup-reference-geometry-unavailable'
                            elif text['status'] == 'unreadable':
                                observed['font_readability'] = 'unreadable'
                                status, reason = 'failed', 'startup-text-unreadable'
                            else:
                                observed['font_readability'] = 'readable'
                        except ScreenCaptureApprovalError:
                            status, reason = 'blocked', 'screen-recording-approval-unavailable'
                        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
                            observed['startup_text'] = {'status': 'capture-failed', 'problem': str(error)}
                            status, reason = 'failed', 'startup-capture-failed'
                else:
                    reason = 'desktop-window-changed'
        else:
            reason = 'desktop-process-identity-unavailable'
    finally:
        if child is not None:
            if window and window_for(server, child, binary) == window:
                observed['normal_close_sent'] = server.normal_close(window, binary)
                if observed['normal_close_sent']:
                    try:
                        child.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        pass
            observed['desktop_exit'] = child.poll()

    retained = [process] if child is not None and observed['desktop_exit'] is None else []
    if status in {'passed', 'blocked'} and (not observed['normal_close_sent'] or observed['desktop_exit'] != 0):
        status, reason = 'failed', 'desktop-normal-close-or-cleanup'
    return {'schema': 1, 'status': status, 'reason': reason, 'observations': observed,
            'cleanup': 'retained' if retained else 'clean', 'retained': retained}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    args = parser.parse_args()
    if platform.system() != 'Darwin':
        parser.error('Mac desktop lifecycle requires a native Mac session')
    args.root.mkdir(mode=0o700)
    output = run_desktop(read_json(args.request), args.root, MacWindowServer())
    atomic_json(args.root / 'result.json', output)
    return {'passed': 0, 'failed': 1, 'blocked': 2}[output['status']]
