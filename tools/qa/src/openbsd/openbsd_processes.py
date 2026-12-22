"""Observe OpenBSD command exits, mapped files and open descriptors."""

from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references


def refusal_with_terminal_warning(argv, transcript, diagnostics):
    """Recognize only the complete sudo warning after a known refusal."""
    from lurker_lab.suites.interfaces.terminal_protocol import AUTHORIZATION, terminal_diagnostics

    warning = b'sudo: unable to restore terminal settings: Inappropriate ioctl for device'
    if (argv[:4] != ['/usr/local/bin/sudo', '-n', '--', '/usr/local/bin/lurker']
            or not diagnostics or not transcript.endswith(b'\n')):
        return False
    lines = bytes(transcript).splitlines()
    if len(lines) != 2 or lines[1] != warning:
        return False
    refusal = lines[0]
    if (not refusal.isascii() or any(c < 32 or c == 127 for c in refusal)
            or AUTHORIZATION.search(refusal) or b'password' in refusal.lower() or b'passphrase' in refusal.lower()):
        return False
    return all(terminal_diagnostics(refusal, diagnostics).values())


def active_references(paths, query):
    return bsd_active_references(paths, query, 'OpenBSD')
