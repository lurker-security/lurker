"""Withheld-output terminal observation for an already admitted isolated child."""

import errno
import os
import select
import termios
import time

from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics, terminal_echo, terminal_prompt


def validate_private_terminal(prompts, credentials, diagnostics, seconds):
    if (not isinstance(prompts, (list, tuple)) or not isinstance(credentials, (list, tuple))
            or not 0 <= len(prompts) == len(credentials) <= 8
            or any(type(value) is not bytes or not 1 <= len(value) <= 256
                   or any(byte < 32 or byte > 126 for byte in value) for value in prompts)
            or any(type(value) is not bytes or not 16 <= len(value) <= 256
                   or any(byte < 32 or byte > 126 for byte in value) for value in credentials)
            or type(seconds) is not int or not 1 <= seconds <= 300):
        raise ValueError('isolated terminal has invalid private input or observation bounds')
    if not isinstance(diagnostics, dict) or len(diagnostics) > 32:
        raise ValueError('isolated terminal diagnostic selection exceeds its bound')
    for name, literal in diagnostics.items():
        if (not isinstance(name, str) or not 1 <= len(name) <= 64
                or any(character not in 'abcdefghijklmnopqrstuvwxyz0123456789-' for character in name)):
            raise ValueError('isolated terminal diagnostic name is invalid')
        if isinstance(literal, dict) and set(literal) == {'line'}:
            literal = literal['line']
        if (not isinstance(literal, str) or not 1 <= len(literal) <= 256
                or any(ord(character) < 32 or ord(character) > 126 for character in literal)):
            raise ValueError('isolated terminal diagnostic must be a bounded ASCII literal')


def observe_private_terminal(master, child, prompts, credentials, diagnostics, seconds, emit):
    """Caller validates before fork and retains its original PID/birth and TTY.

    Emit only frozen metadata and diagnostic Booleans. Never emit raw output,
    output digests, credentials, or late bytes. Do not close or signal a child.
    On every observation failure, drain and reap the same original child before
    returning. The caller must not close its terminal until this function ends.
    """
    validate_private_terminal(prompts, credentials, diagnostics, seconds)
    transcript = bytearray()
    consumed = supplied = 0
    pending = hidden_since = status = failure = None
    eof = False
    deadline = time.monotonic() + seconds
    def read(wait):
        nonlocal eof
        if eof:
            time.sleep(wait)
            return b''
        if not select.select([master], [], [], wait)[0]:
            return b''
        try:
            block = os.read(master, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            block = b''
        if not block:
            eof = True
        return block
    def capture(block):
        nonlocal failure
        available = 1024*1024 - len(transcript)
        transcript.extend(block[:available])
        if len(block) > available:
            failure = failure or 'transcript-limit'
        if any(secret in transcript for secret in credentials):
            failure = 'credential-exposed'
    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                failure = 'deadline'
                break
            block = read(min(0.01 if pending is not None else 0.05, deadline - now))
            if block:
                capture(block)
                if failure:
                    break
                event, consumed = terminal_prompt(transcript, consumed, prompts, supplied, pending)
                if event in {'authorization-prompt', 'unexpected-credential-prompt'}:
                    failure = event
                    break
                if event == 'prompt':
                    pending, hidden_since = time.monotonic(), None
            found, observed = os.waitpid(child, os.WNOHANG)
            if found:
                status = observed
                break
            if pending is not None:
                event, hidden_since = terminal_echo(pending, hidden_since, time.monotonic(), termios.tcgetattr(master)[3])
                if event == 'ready':
                    outgoing = memoryview(credentials[supplied] + b'\n')
                    while outgoing:
                        written = os.write(master, outgoing)
                        if written <= 0:
                            raise ValueError('isolated private terminal write did not advance')
                        outgoing = outgoing[written:]
                    supplied += 1
                    pending = hidden_since = None
                elif event == 'terminal-echo-enabled':
                    failure = event
                    break
        while status is not None and not eof:
            block = read(0)
            if not block:
                break
            capture(block)
            if failure:
                break
        if status is None:
            found, observed = os.waitpid(child, os.WNOHANG)
            if found:
                status = observed
        if not failure and supplied != len(prompts):
            failure = 'incomplete-prompt-sequence'
        observation = {'schema': 1, 'pid': child, 'output_policy': 'withhold',
                       'exit': os.waitstatus_to_exitcode(status) if status is not None else None,
                       'retained': status is None, 'protocol_valid': failure is None, 'protocol_error': failure,
                       'prompts': supplied, 'captured_native_bytes': len(transcript),
                       'diagnostics': terminal_diagnostics(transcript, diagnostics)}
        emit('observation', observation)
    finally:
        # No late output is added to the observation, even on an internal error.
        while status is None:
            try:
                read(0.1)
            except OSError:
                time.sleep(0.1)
            found, observed = os.waitpid(child, os.WNOHANG)
            if found:
                status = observed
        terminal = {'schema': 1, 'pid': child, 'exit': os.waitstatus_to_exitcode(status), 'retained': False}
        emit('terminal', terminal)
    return {'observation': observation, 'terminal': terminal}
