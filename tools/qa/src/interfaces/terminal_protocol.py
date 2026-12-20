"""Shared stdlib-only prompt and echo checks for private terminal supervisors."""

import re
import termios


AUTHORIZATION = re.compile(rb"(?:\[sudo\]|\bsudo\b|\bdoas\b|polkit|(?:authentication|authorization)[^\r\n]{0,128}[:?][ \t]*$|password for\b)", re.I)
CREDENTIAL = re.compile(rb"(?:passphrase|password)[^\r\n]{0,128}:[ \t]*$", re.I)
OSC = re.compile(rb"\x1b\].*?(?:\x07|\x1b\\)", re.S)
CSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")


def visible_terminal_text(transcript):
    data = bytes(transcript)
    return CSI.sub(b'', OSC.sub(b'', data)) if b'\x1b' in data else data


def terminal_prompt(transcript, consumed, prompts, supplied, pending, matcher=None):
    visible = visible_terminal_text(transcript)
    plain = b'\x1b' not in transcript
    tail = visible[consumed:]
    if AUTHORIZATION.search(tail):
        return 'authorization-prompt', consumed
    if pending is None:
        if matcher is not None:
            event=matcher.match(tail,supplied)
            if event!='waiting':return event,len(visible) if event=='prompt' else consumed
        elif supplied < len(prompts) and tail.rstrip(b' \t').endswith(prompts[supplied].rstrip(b' \t')):
            return 'prompt', len(visible)
        if CREDENTIAL.search(tail):
            return 'unexpected-credential-prompt', consumed
    # Keep enough look-behind for the bounded prompt and authorization patterns.
    # Inspect every new byte before advancing, including a large current read.
    # A later escape terminator can change earlier visible offsets. Preserve
    # the original cursor whenever display escapes are present.
    lookbehind=512 if matcher is None else matcher.lookbehind
    return 'waiting', max(consumed, len(visible) - lookbehind) if plain else consumed


def terminal_echo(pending, hidden_since, now, flags):
    if not flags & (termios.ECHO | termios.ECHONL):
        hidden_since = now if hidden_since is None else hidden_since
        if now - hidden_since >= 0.1:
            return 'ready', hidden_since
    else:
        hidden_since = None
    if now - pending >= 1.0:
        return 'terminal-echo-enabled', hidden_since
    return 'waiting', hidden_since


def terminal_diagnostics(transcript, diagnostics):
    return {name: literal.encode('ascii') in transcript if isinstance(literal, str)
            else bytes(transcript).splitlines().count(literal['line'].encode('ascii')) == 1
            for name, literal in diagnostics.items()}
