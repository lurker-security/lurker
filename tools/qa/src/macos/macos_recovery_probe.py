"""Read native evidence for a Mac build that stopped before its first build child."""

from inspect import getsource


def observe_prelaunch(round_id, job_path, source_path, result_path, request_sha256, case_prefix, transaction, sudo):
    import hashlib
    import json
    import os
    from pathlib import Path
    import plistlib
    import stat
    import subprocess

    job, source, results = map(Path, (job_path, source_path, result_path))
    for root in (job, source, results):
        metadata = root.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or root.resolve() != root:
            raise ValueError('original Mac job path no longer belongs to its login user')
    if hashlib.sha256((job / 'request.json').read_bytes()).hexdigest() != request_sha256:
        raise ValueError('original native dispatch request changed')
    case = job / 'cases' / case_prefix
    pipeline = case / 'native-build-pipeline'
    if (pipeline.resolve() != pipeline or sorted(path.name for path in pipeline.iterdir()) != ['request.json']
            or (case / 'distribution-audit').exists() or (case / 'distribution-audit').is_symlink()):
        raise ValueError('Mac build or disk-image audit activity exists in the original journal')

    births = {}
    records = {'launcher': job / 'launcher.json', 'worker': job / 'worker.json',
               'build': case / 'native-build-exit/process.json'}
    for name, path in records.items():
        saved = json.loads(path.read_text())
        if type(saved.get('pid')) is not int or saved['pid'] <= 0 or not saved.get('signature'):
            raise ValueError('original Mac worker process identity is incomplete')
        observed = subprocess.run(['/bin/ps', '-p', str(saved['pid']), '-o', 'lstart='],
                                  capture_output=True, text=True, timeout=10)
        if observed.returncode != 1 or observed.stderr or observed.stdout:
            raise ValueError('original Mac worker is active or its exit is unverified')
        births[name] = saved
    for path in (job, source, results):
        observed = subprocess.run([sudo, '-n', '/usr/sbin/lsof', '+D', str(path)], capture_output=True, timeout=25)
        if observed.returncode != 1 or observed.stdout or observed.stderr:
            raise ValueError('original Mac job still has open files or their absence is unverified')
    for base in ('/opt/srv/build/lurker/protected/lab/macos-app-transactions/',
                 '/opt/srv/build/lurker/protected/macos-apps/', '/opt/srv/build/lurker/protected/macos-app-inputs/'):
        observed = subprocess.run([sudo, '-n', '/bin/sh', '-c', 'test ! -e "$1" && test ! -L "$1"',
                                   'observe-transaction', base + transaction], capture_output=True, timeout=10)
        if observed.returncode != 0 or observed.stdout or observed.stderr:
            raise ValueError('original Mac app transaction exists or its absence is unverified')
    images = plistlib.loads(subprocess.check_output(['/usr/bin/hdiutil', 'info', '-plist'], timeout=10))['images']
    mounts = subprocess.check_output(['/sbin/mount'], text=True, timeout=10)
    if (not isinstance(images, list) or any(round_id in entry['image-path'] for entry in images)
            or not mounts or round_id in mounts):
        raise ValueError('original Mac job has a disk image or mount, or its absence is unverified')
    return {'schema': 1, 'terminal': json.loads((job / 'terminal.json').read_text()), 'births': births,
            'native_resources_absent': True}


NATIVE_PROBE = "import json,sys\n" + getsource(observe_prelaunch) + "\nprint(json.dumps(observe_prelaunch(*sys.argv[1:])))"
