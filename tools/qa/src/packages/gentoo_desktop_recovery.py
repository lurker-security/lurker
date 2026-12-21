"""Reconcile an S07 Gentoo observer refusal before any private input."""

import hashlib
from pathlib import Path
import re

from lurker_lab.common.records import json_bytes, load_json
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.schema import digest
from .gentoo_mutation import ROOT_MUTATE


def refused_desktop(bundle, plan, sha, job):
    rows = [row for row in plan['plan'] if row['host'] == 'gentoo']
    if sorted(row['id'] for row in rows) != ['B05', 'B06', 'S07']:
        raise ValueError('Gentoo desktop recovery requires an isolated S07 pilot')
    cases = {row['id']: bundle.json(case_path(row['key'])) for row in rows}
    prefixes = {row['id']: Path(case_path(row['key'])).stem for row in rows}

    def evidence(case, label):
        return bundle.json('evidence/' + prefixes[case] + '-' + label + '.json')

    def failed_at(case, name):
        return (cases[case]['status'] == 'FAIL'
                and [s['id'] for s in cases[case]['steps'] if s['status'] != 'PASS'] == [name])

    artifact = digest(cases['B05']['artifact_sha256'])
    transaction = hashlib.sha256((sha + '/' + cases['B05']['key']).encode()).hexdigest()[:32]
    if (cases['B05']['status'] != 'PASS' or not failed_at('S07', 'private-input-completed')
            or not failed_at('B06', 'all-live-resources-closed')
            or any(case['artifact_sha256'] != artifact for case in cases.values())
            or evidence('B05', 'initial-installation') != dict(query='', query_exit=0, audit='', audit_exit=0, conflicts=[])
            or evidence('B05', 'installation-mode') != dict(mode='install-supplied-package', sha256=artifact)):
        raise ValueError('no isolated pre-input failure with a previously absent package')
    command = evidence('B06', 'package-probe-command')
    python = command['argv'][2]
    probe = evidence('B06', 'package-probe-observation')
    if (not re.fullmatch(r'/usr/bin/python3\.[0-9]+', python) or command['argv'][3:] != ['-I', '-S', '-B', '-c', ROOT_MUTATE]
            or command['exit'] != 0 or command['status'] != 'completed' or command['retained'] is not False
            or probe['transaction'] != transaction or probe['sha256'] != artifact or probe['action'] != 'probe'
            or probe['exit'] != 0 or probe['stage'] != 'installed' or probe['candidate_processes'] != []
            or probe['files']['bytes_match'] is not True or probe['files']['admin_owned'] is not True):
        raise ValueError('Gentoo package probe differs from the recorded transaction')
    root = job / 'cases' / prefixes['S07'] / 'mismatch'
    retained = [dict(kind='desktop-mismatch-state', operation=str(root), reason='protocol')]
    expected = [prefixes['S07'], prefixes['B06'], 'package-' + transaction, 'native-process-ownership']
    before = evidence('S07', 'storage-before')
    result = evidence('S07', 'desktop-mismatch')
    display = result['desktop']
    observer, = result['retained']
    eventual = evidence('S07', 'desktop-eventual-cleanup')
    if (bundle.json('host.json')['retained'] != expected or before['valid'] is not True
            or before != evidence('S07', 'storage-after') or result['mismatch'] is not None
            or result['helper_execution'] is not None or observer['role'] != 'helper-execution-observer'
            or display['inputs'] != [] or display['states'] != [] or display['cleanup'] != 'clean' or display['retained']
            or display['observations']['normal_close_sent'] is not True or display['observations']['desktop_exit'] != 0
            or eventual != dict(schema=1, cleanup='clean', desktop_resources_closed=True, helper_processes_closed=True)
            or evidence('S07', 'retained-resources') != dict(resources=retained)
            or evidence('B06', 'live-resource-ledger') != dict(resources=[], retained=retained, pending_cleanup=[prefixes['S07']])):
        raise ValueError('Gentoo S07 is not a closed pre-input observer refusal')
    pids = [p['pid'] for p in [*display['processes'], observer, evidence('S07', 'desktop-mismatch-run-command')['process']]]
    if not all(type(pid) is int and pid > 1 for pid in pids):
        raise ValueError('invalid Gentoo process identities')
    return transaction, python, artifact, [str(root), observer['pid'], pids]


# Check the private workspace as its login user. Never pass a private script,
# file or workspace path to the administrator transaction.
CHECK = r"""
import json, os, re, stat, sys
from pathlib import Path
path, pid, pids = json.load(sys.stdin)
root = Path(path)
if os.getuid() == 0 or root.resolve(strict=True) != root:
    raise ValueError('original login workspace required')
watch = root / 'helper-execution'
home = root / 'display/home'
for directory in (root, root/'display', home, watch):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('unsafe private desktop directory')
def absent(entry):
    try:
        entry.lstat()
    except FileNotFoundError:
        return True
    return False

if not absent(root/'negative-target'):
    raise ValueError('the original target directory exists')
if any(not absent(Path('/proc')/str(p)) for p in pids):
    raise ValueError('a recorded desktop or observer PID is still present')
if not all(absent(watch/name) for name in ('after.json', 'after-terminal.json', 'completed.json')):
    raise ValueError('observer advanced past the initial control')

def record(name):
    with os.fdopen(os.open(watch/name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size > 65536:
            raise ValueError('invalid observer record')
        return json.loads(stream.read(65537))
if not absent(watch/'ready.json'):
    # A gated capabilities control may have been registered before the
    # observer refused. Require both native processes to have exited.
    ready = record('ready.json')
    control = record('before.json')['process']
    if (ready['state'] != 'ready' or control['ppid'] != ready['guardian']['pid']
            or control['boot'] != ready['observer']['boot']):
        raise ValueError('initial gated control has no original observer')
    for process in (control, ready['observer']):
        number = process['pid']
        if type(number) is not int or number <= 1 or not absent(Path('/proc')/str(number)):
            raise ValueError('the observer or its gated control has not retired')
elif not all(absent(watch/name) for name in ('before.json', 'before-terminal.json')):
    raise ValueError('control without an admitted observer')
end = record('eventual.json')
refusal = record('refused.json')
if (end['process']['pid'] != pid or end['controls_reaped'] is not True or end['exit'] != 1
        or refusal['state'] != 'refused' or refusal['resources_closed'] is not True):
    raise ValueError('observer refusal has no terminal receipt')
# Fontconfig can populate its login cache while the new window starts,
# before the first observer request. Keep the cache and the failed case.
def entries(directory):
    for index, path in enumerate(directory.iterdir()):
        if index >= 1024:
            raise ValueError('unexpected desktop home entry count')
        yield path, path.lstat()

pending = [home]
font_links = 0
while pending:
    folder = pending.pop()
    for path, info in entries(folder):
        name = path.relative_to(home).as_posix()
        directory = name in {'.cache', '.cache/fontconfig'} and stat.S_ISDIR(info.st_mode)
        # A font cache can itself be a symlink. Observe only its directory
        # entry. Never open its target, descend through it or remove it.
        cache = re.fullmatch(r'[a-fA-F0-9-]{32,64}-(?:le|be)(?:32|64)\.cache-[0-9]+', path.name)
        link = cache and stat.S_ISLNK(info.st_mode)
        font = (folder == home/'.cache/fontconfig' and info.st_nlink == 1 and info.st_size <= 16777216
                and (link or (stat.S_ISREG(info.st_mode) and (path.name == 'CACHEDIR.TAG' or cache))))
        if not (directory or font) or info.st_uid != os.getuid() or info.st_dev != home.lstat().st_dev:
            label = '/'.join(part if part in {'.cache', '.config', 'fontconfig', '.local', 'share', '.dbus', 'lurker'} else '?' for part in path.relative_to(home).parts)
            shape = re.sub('[A-Za-z]+', 'x', re.sub('[0-9]+', '0', path.name))
            shape = re.sub('[^x0._-]', '?', shape)
            raise ValueError(f'unexpected private desktop entry in {label}, pattern {shape[:96]}, '
                             f'regular={stat.S_ISREG(info.st_mode)}, links={info.st_nlink}, owner={info.st_uid==os.getuid()}')
        if max(info.st_mtime_ns, info.st_ctime_ns) > (watch/'launch.json').lstat().st_mtime_ns:
            raise ValueError('private S07 home changed after observer launch')
        if link:
            font_links += 1
        if directory:
            pending.append(path)
print(json.dumps([refusal['error_type'], refusal['failure_site'], font_links]))
"""


def restore_desktop(transport, owner, sudo, python, transaction, artifact, workspace):
    result = transport.run([python, '-I', '-S', '-B', '-c', CHECK], data=json_bytes(workspace), timeout=30)
    error, location, links = load_json(result.stdout)
    if (result.stderr or type(links) is not int or not 0 <= links <= 1024
            or not isinstance(error, str) or not error.isidentifier() or set(location) != {'function', 'line'}
            or not isinstance(location['function'], str) or not location['function'].isidentifier() or type(location['line']) is not int):
        raise ValueError('invalid Gentoo observer failure location')
    attempt = restore_transaction(transport, owner, sudo, python, transaction, artifact, 'S07')
    return dict(error=error, location=location, font_cache_links=links, restored=True, attempt=attempt, sha256=artifact)


def restore_transaction(transport, owner, sudo, python, transaction, artifact, case):
    attempt = hashlib.sha256((transaction + '/' + case + '/recovery').encode()).hexdigest()[:32]
    command = dict(schema=1, lock=owner, transaction=transaction, action='restore', attempt=attempt)
    result = transport.run([sudo, '-n', python, '-I', '-S', '-B', '-c', ROOT_MUTATE],
                           data=json_bytes(command), timeout=3900)
    proof = load_json(result.stdout)
    if (result.stderr or proof['transaction'] != transaction or proof['sha256'] != artifact
            or proof['action'] != 'restore' or proof['attempt'] != attempt or proof['stage'] != 'restored'
            or proof['candidate_processes'] != [] or proof['exit'] != 0 or proof['initial_restored'] is not True):
        raise ValueError('Gentoo initial package state could not be verified')
    return attempt
