"""Close the original read-only FreeBSD CryFS metadata mount normally."""

import os
from pathlib import Path
import platform
import subprocess
import sys
import time

from lurker_lab.common.records import json_bytes
from .bundles import load_json
from .mount_paths import mount_root_metadata
from .mount_probe import NativeMountProbe
from .pkg_inputs import administrator_file


FREEBSD_BACKEND = '/usr/local/libexec/lurker/backends/cryfs'
UNMOUNT = '/sbin/umount'


def freebsd_profile_command(inputs, compiled, argv):
    bootstrap = '''import hashlib,runpy,sys
with open(sys.argv[1],'rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
if actual!=sys.argv[2]:raise SystemExit(64)
sys.path.insert(0,sys.argv[1]);sys.argv=['cryfs-profile-close',*sys.argv[3:]]
runpy.run_module('lurker_lab.suites.cryfs_profile_close',run_name='__main__')
'''
    return [inputs.tools['python'], '-I', '-S', '-B', '-c', bootstrap, str(inputs.tools_archive), inputs.tools_sha256,
            json_bytes(compiled).decode('utf-8'), *argv]


def close_readonly_mount(probe, source, target, original, child):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline and child.poll() is None:
        if not os.path.ismount(target):
            time.sleep(0.1)
            continue
        native = probe.read_mount(str(target))
        if (native['filesystem'] != 'fusefs.cryfs' or native['source'] != f'cryfs@{source}'
                or native['readonly'] is not True or native['root']['uid'] != os.getuid()
                or native['mountpoint'] != str(target) or native['fsid_authority'] != 'descriptor'
                or probe.read_mount(str(target)) != native or child.poll() is not None):
            raise ValueError('FreeBSD CryFS mounted a different source or mountpoint')
        result = subprocess.run([UNMOUNT, str(target)], stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        if result.returncode != 0 or os.path.ismount(target) or mount_root_metadata(target.lstat()) != original:
            raise ValueError('FreeBSD did not close the original read-only CryFS mount')
        return child.wait(timeout=20)
    raise ValueError('The original read-only FreeBSD CryFS mount did not appear')


def main():
    try:
        compiled, *argv = sys.argv[1:]
        source, target = map(Path, argv[-2:])
        env, _ = administrator_file('/usr/bin/env')
        backend, _ = administrator_file(FREEBSD_BACKEND)
        unmount, _ = administrator_file(UNMOUNT)
        if (platform.system() != 'FreeBSD' or not 0 < os.getuid() == os.geteuid()
                or source != source.resolve(strict=True) or not source.is_relative_to('/var/db/lurker-lab/plain-ufs2')
                or source.name != 'vault' or target != Path.cwd() / 'payload/mount' or target != target.resolve(strict=True)
                or argv[0] != env or argv[4:-2] != [backend, '--foreground', '-o', 'ro'] or unmount != UNMOUNT
                or os.path.ismount(target)):
            raise ValueError('FreeBSD CryFS close requires the assigned private metadata fixture')
        original = mount_root_metadata(target.lstat())
        if original['uid'] != os.getuid() or original['mode'] != 0o40700:
            raise ValueError('FreeBSD CryFS close requires the original caller mountpoint')
        probe = NativeMountProbe(load_json(compiled.encode('utf-8')))
        # The enclosed process inherits the private terminal. A close error
        # leaves the supervisor to record any process that remains active.
        with subprocess.Popen(argv) as child:
            return close_readonly_mount(probe, source, target, original, child)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f'FreeBSD CryFS close failed ({type(error).__name__}).', file=sys.stderr, flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
