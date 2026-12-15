"""Check the native volume list before targeting a row on the private X11 desktop."""

from pathlib import Path

from lurker_lab.common.commands import execute
from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.suites.linux.linux_state import mount_inventory


def linux_volume_matches(claim, chain, *, directory=Path('/dev/mapper'), mounts=Path('/proc/self/mountinfo')):
    try:
        entries = [path for path in directory.iterdir() if path.name.startswith('lurker_')]
    except FileNotFoundError:
        entries = []
    if chain is None:
        return not entries
    mapper = chain['mapper']
    if len(entries) != 1 or entries[0].name != mapper['name'] or str(entries[0].resolve(strict=True)) != mapper['path']:
        return False
    rows = mount_inventory(mounts.read_text())
    matches = [row for row in rows if row['mountpoint'] == claim['mountpoint']
               or row['source'].startswith('/dev/') and str(Path(row['source']).resolve()) == mapper['path']]
    if len(matches) != 1:
        return False
    row = matches[0]
    return (row['mountpoint'] == claim['mountpoint'] and str(row['id']) == str(chain['mount']['mount_id'])
            and str(Path(row['source']).resolve(strict=True)) == mapper['path']
            and 'rw' in row['options'] and 'ro' not in row['options'])


def bsd_volume_matches(response, claim):
    if (not isinstance(response, dict) or response.get('ok') is not True or response.get('error') is not None
            or not isinstance(response.get('volumes'), list)):
        raise ValueError('desktop native listing failed')
    rows = response['volumes']
    if claim is None:
        return not rows
    return (len(rows) == 1 and rows[0]['privilege_mode'] == 'privileged' and rows[0]['readonly'] is False
            and rows[0]['source_path'] == claim['image'] and rows[0]['mountpoint'] == claim['mountpoint'])


def desktop_volume_matches(case, environment, system, helper, label, *, claim=None, chain=None):
    """Read the same native namespace as the desktop. Keep unrelated paths private."""
    case.guard()
    if case.retained or (claim is None) != (chain is None):
        raise ValueError('desktop volume observation lacks its original binding')
    label = 'desktop-volumes-' + label
    if system == 'Linux':
        matched = linux_volume_matches(claim, chain)
    else:
        # This read-only query runs outside the traced desktop tree. It cannot
        # supply an execution event for an application create, unlock or lock.
        path, digest = helper
        if sha256_file(path) != digest:
            raise ValueError('installed desktop helper changed')
        result = execute([path, 'list-native'], case.work, environment, case.work / label, 30, case.plan['deadline'])
        if result['retained']:
            case.cleanup = 'unknown'
            case.retained.append({'kind': 'process', **result['process'], 'operation': str(case.work / label), 'reason': 'timeout'})
        case.add_evidence(label + '-command', result)
        if (result['status'] != 'completed' or result['exit'] != 0 or result['captured_native_bytes'] > 1024**2
                or sha256_file(path) != digest):
            raise ValueError('desktop native listing did not complete')
        matched = bsd_volume_matches(read_json(Path(result['log'])), claim)
    case.add_evidence(label, {'expected': 'empty' if claim is None else 'one-owned-writable', 'matched': matched})
    return matched
