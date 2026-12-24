"""Close the original BSD CryFS metadata mount normally."""

import os
from pathlib import Path
import platform
import subprocess
import sys
import time

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import NativeMountProbe
from lurker_lab.suites.netbsd.netbsd_cryfs_mapping import cryfs_mount_matches
from lurker_lab.common.recipes.pkg_inputs import administrator_file


BSD_PATHS = {'FreeBSD': ('/usr/local/libexec/lurker/backends/cryfs', '/srv/build/lurker/protected/lab/plain-ufs2'),
             'NetBSD': ('/usr/pkg/libexec/lurker/backends/cryfs', '/srv/build/lurker/protected/lab/netbsd-plain-ffs')}
UNMOUNT = '/sbin/umount'


def bsd_profile_command(inputs, compiled, argv):
    bootstrap = '''import hashlib,runpy,sys
with open(sys.argv[1],'rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
if actual!=sys.argv[2]:raise SystemExit(64)
sys.path.insert(0,sys.argv[1]);sys.argv=['cryfs-profile-close',*sys.argv[3:]]
runpy.run_module('lurker_lab.suites.directories.cryfs_profile_close',run_name='__main__')
'''
    return [inputs.tools['python'], '-I', '-S', '-B', '-c', bootstrap, str(inputs.tools_archive), inputs.tools_sha256,
            json_bytes(compiled).decode('utf-8'), *argv]


def assigned_mount(native, source):
    if native['system'] == 'FreeBSD':
        return (native['filesystem'] == 'fusefs.cryfs' and native['source'] == f'cryfs@{source}'
                and native['readonly'] is True)
    return native['system'] == 'NetBSD' and cryfs_mount_matches(native, str(source))


def profile_mount_options(system):
    # The NetBSD compatibility layer registers a writable PUFFS mount even
    # for "-o ro". The metadata case uses the normal open with no payload writes.
    return [] if system == 'NetBSD' else ['-o', 'ro']


def close_profile_mount(probe, source, target, original, child):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline and child.poll() is None:
        if not probe.mount_present(str(target)):
            time.sleep(0.1)
            continue
        native = probe.read_mount(str(target))
        if (not assigned_mount(native, source)
                or native['root']['uid'] != os.getuid()
                or native['mountpoint'] != str(target) or native['fsid_authority'] != 'descriptor'
                or probe.read_mount(str(target)) != native or child.poll() is not None):
            raise ValueError('CryFS mounted a different source or mountpoint')
        result = subprocess.run([UNMOUNT, str(target)], stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        if result.returncode != 0 or probe.mount_present(str(target)) or mount_root_metadata(target.lstat()) != original:
            raise ValueError('The original CryFS metadata mount did not close')
        return child.wait(timeout=20)
    raise ValueError('The original CryFS metadata mount did not appear')


def main():
    try:
        compiled, *argv = sys.argv[1:]
        source, target = map(Path, argv[-2:])
        system = platform.system()
        if system not in BSD_PATHS:
            raise ValueError('CryFS normal close requires its assigned BSD system')
        original_backend, backing_root = BSD_PATHS[system]
        env, _ = administrator_file('/usr/bin/env')
        backend, _ = administrator_file(original_backend)
        unmount, _ = administrator_file(UNMOUNT)
        if (not 0 < os.getuid() == os.geteuid()
                or source != source.resolve(strict=True) or not source.is_relative_to(backing_root)
                or source.name != 'vault' or target != Path.cwd() / 'payload/mount' or target != target.resolve(strict=True)
                or argv[0] != env or argv[4:-2] != [backend, '--foreground', *profile_mount_options(system)]
                or unmount != UNMOUNT):
            raise ValueError('CryFS close requires the assigned private metadata fixture')
        probe = NativeMountProbe(load_json(compiled.encode('utf-8')))
        if probe.mount_present(str(target)):
            raise ValueError('The private CryFS target already has a mount')
        original = mount_root_metadata(target.lstat())
        if original['uid'] != os.getuid() or original['mode'] != 0o40700:
            raise ValueError('CryFS close requires the original caller mountpoint')
        # The enclosed process inherits the private terminal. A close error
        # leaves the supervisor to record any process that remains active.
        child = subprocess.Popen(argv)
        return close_profile_mount(probe, source, target, original, child)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f'BSD CryFS close failed ({type(error).__name__}).', file=sys.stderr, flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
