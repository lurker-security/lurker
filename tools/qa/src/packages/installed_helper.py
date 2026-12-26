"""Verify that the installed package still matches its original inventory."""

from .installed import macos_candidate
from .installed_files import observe_files


def installed_package_unchanged(state):
    installed = state['installed']
    layout = installed.get('layout', 'linux')
    observed = (macos_candidate(installed, state) if layout == 'macos'
                else observe_files(installed['files'], layout=layout))
    return observed
