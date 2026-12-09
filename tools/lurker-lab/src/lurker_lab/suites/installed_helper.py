"""Resolve the helper only from the admitted native package inventory."""

from pathlib import Path
import re

from .installed import installed_candidate, macos_candidate
from .installed_files import observe_files


def installed_helper(case, state, *, installed_cli=None):
    installed = state['installed']
    if installed_cli is None:
        cli = installed_candidate(case, state)
    else:
        first = case.steps[0] if case.steps else {}
        if (case.recipe['id'] != 'D02' or installed_cli != installed['path']
                or installed_cli != '/usr/lib/lurker/bin/lurker'
                or case.artifact_sha256 != installed['sha256']
                or first.get('id') != 'installed-artifact-match' or first.get('status') != 'PASS'):
            raise ValueError('D02 helper requires the previously verified installed DEB candidate')
        cli = installed_cli
    mac = installed.get('layout') == 'macos'
    path = str(Path(cli).with_name('lurker-helper'))
    name = 'Contents/MacOS/lurker-helper' if mac else path.lstrip('/')
    record = installed['files'].get(name)
    admitted = (isinstance(record, dict) and isinstance(record.get('sha256'), str)
                and re.fullmatch('[a-f0-9]{64}', record['sha256']) is not None
                and (type(record.get('mode')) is int and record['mode'] == 0o755 if mac
                     else record.get('executable') is True))
    case.check('installed-helper-admitted', bool(admitted))
    case.add_evidence('installed-helper', {'path':path, 'sha256':record['sha256'],
                                         'package_sha256':installed['sha256'], 'layout':installed.get('layout', 'linux')})
    return path


def installed_package_unchanged(state):
    installed = state['installed']
    layout = installed.get('layout', 'linux')
    observed = (macos_candidate(installed, state) if layout == 'macos'
                else observe_files(installed['files'], layout=layout))
    return observed
