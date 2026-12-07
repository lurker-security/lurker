"""Select Apple tools for fixed administrator code, outside the user SDK."""

from pathlib import Path

from .pkg_inputs import administrator_file


APPLE_PYTHON = Path('/Library/Developer/CommandLineTools/usr/bin/python3')
APPLE_FRAMEWORK = '/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/'


def administrator_python():
    if not APPLE_PYTHON.exists():
        raise ValueError('Apple Command Line Tools Python is unavailable; apply the native setup profile')
    resolved, _ = administrator_file(APPLE_PYTHON)
    if not resolved.startswith(APPLE_FRAMEWORK) or '/bin/python3' not in resolved:
        raise ValueError('administrator Python resolves outside the protected Apple tool framework')
    return resolved
