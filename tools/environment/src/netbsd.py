"""Prepare NetBSD puffs access, libperfuse sockets and X11 test tools."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

from lurker_lab.common.checks.probes import capability
from lurker_lab.common.dependencies import inputs
from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_json
from lurker_lab.common.scratch import NETBSD_PRIVATE_TMP
from .packages import command
from .profiles import bsd_python
from .protected_install import trusted_path


NATIVE_PYTHON = bsd_python("netbsd")
GROUP = "lurker-lab-fuse"
MIN_SOCKBUF = 4194304
EXPECTED = {"usermount": "1", "at_boot": "1", "device_group": GROUP, "device_mode": 0o660,
            "link_group": GROUP, "link_mode": 0o770, "member": True, "login_access": True,
            "sbmax_ready": True, "sbmax_at_boot_ready": True}

SETTINGS = r'''
import grp
import json
import os
import pathlib
import pwd
import stat
import subprocess
import sys

assert os.geteuid() == 0
os.umask(0o022)
action = sys.argv[1]
uid = int(sys.argv[2])
minimum = int(sys.argv[3])
assert uid > 0 and action in ('inspect', 'apply')
account = pwd.getpwuid(uid)
group_name = 'lurker-lab-fuse'
device = pathlib.Path('/dev/putter')
link = pathlib.Path('/dev/puffs')
config = pathlib.Path('/etc/sysctl.conf')


def managed_group():
    try:
        return grp.getgrnam(group_name)
    except KeyError:
        return None


def group_label(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return f'unmapped GID {gid}'


def observe():
    group = managed_group()
    boot = {}
    if config.exists():
        for line in config.read_text().splitlines():
            key, separator, item = line.partition('#')[0].partition('=')
            if separator:
                boot[key.strip()] = item.strip()
    device_info = device.stat()
    link_info = link.lstat()
    access = subprocess.run(
        ['/bin/sh', '-c', 'test -r /dev/puffs && test -w /dev/puffs'],
        user=uid, group=account.pw_gid, extra_groups=os.getgrouplist(account.pw_name, account.pw_gid),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode == 0
    live = subprocess.check_output(['/sbin/sysctl', '-n', 'vfs.generic.usermount'], text=True).strip()
    return {
        'usermount': live,
        'at_boot': boot.get('vfs.generic.usermount'),
        'sbmax': int(subprocess.check_output(['/sbin/sysctl', '-n', 'kern.sbmax'])),
        'sbmax_at_boot': int(boot.get('kern.sbmax', 0)),
        'device_group': group_label(device_info.st_gid),
        'device_mode': stat.S_IMODE(device_info.st_mode),
        'link_group': group_label(link_info.st_gid),
        'link_mode': stat.S_IMODE(link_info.st_mode),
        'member': bool(group and group.gr_gid in os.getgrouplist(account.pw_name, account.pw_gid)),
        'login_access': access,
    }


def apply_settings():
    info = device.lstat()
    assert stat.S_ISCHR(info.st_mode) and info.st_uid == 0
    assert link.is_symlink() and os.readlink(link) == 'putter' and link.lstat().st_uid == 0
    group = managed_group()
    if group is None:
        subprocess.run(['/usr/sbin/groupadd', group_name], check=True, capture_output=True)
        group = grp.getgrnam(group_name)
    old_groups = set(os.getgrouplist(account.pw_name, account.pw_gid))
    if group.gr_gid not in old_groups:
        # NetBSD usermod -G adds a secondary group and keeps existing memberships.
        subprocess.run(['/usr/sbin/usermod', '-G', group_name, account.pw_name],
                       check=True, capture_output=True)
        assert old_groups | {group.gr_gid} <= set(os.getgrouplist(account.pw_name, account.pw_gid))
    os.chown(device, 0, group.gr_gid)
    os.chmod(device, 0o660)
    os.lchown(link, 0, group.gr_gid)
    os.lchmod(link, 0o770)
    current = observe()
    updates = []
    if current['usermount'] != '1':
        subprocess.run(['/sbin/sysctl', '-w', 'vfs.generic.usermount=1'], check=True, capture_output=True)
    if current['at_boot'] != '1':
        updates.append('vfs.generic.usermount=1')
    if current['sbmax'] < minimum:
        subprocess.run(['/sbin/sysctl', '-w', f'kern.sbmax={minimum}'], check=True, capture_output=True)
    if current['sbmax_at_boot'] < minimum:
        updates.append('kern.sbmax=' + str(max(minimum, current['sbmax'])))
    if updates:
        descriptor = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o644)
        try:
            info = os.fstat(descriptor)
            assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
            os.write(descriptor, ('\n# lurker-lab puffs\n' + '\n'.join(updates) + '\n').encode())
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


if action == 'apply':
    apply_settings()
print(json.dumps(observe()))
'''


def snapshot(identity, action="inspect"):
    trusted_path(NATIVE_PYTHON)
    result = command([identity.sudo, "-n", NATIVE_PYTHON, "-I", "-S", "-c", SETTINGS, action, str(identity.uid),
                      str(MIN_SOCKBUF)])
    state = json.loads(result.stdout)
    for name in ("sbmax", "sbmax_at_boot"):
        state[name + "_ready"] = state.pop(name) >= MIN_SOCKBUF
    return state


# The base X client set alone does not supply Xlib headers, Fontconfig
# configuration or Xvfb. Select only the files needed on a headless builder.
NETBSD = inputs("netbsd")
RELEASE, ARCH = NETBSD["release"], NETBSD["architecture"]
X11_URL = f"https://cdn.netbsd.org/pub/NetBSD/NetBSD-{RELEASE}/{ARCH}/binary/sets/"
X11_SETS = {
    "xcomp": ("/usr/X11R7/include/X11/Xlib.h", ("./usr/X11R7/include", "./usr/X11R7/lib/pkgconfig")),
    "xetc": ("/etc/fonts/fonts.conf", ("./etc/fonts",)),
    "xserver": ("/usr/X11R7/bin/Xvfb", ("./usr/X11R7/bin/Xvfb",)),
}
INSTALL_X11 = r'''
set -eu
''' + NETBSD_PRIVATE_TMP + r'''archive=$(/usr/bin/mktemp "$scratch/lurker-x11.XXXXXXXX")
trap '/bin/rm -f "$archive"' EXIT
trap 'exit 1' HUP INT TERM
/bin/cat > "$archive"
test "$(/usr/bin/sha256 -q "$archive")" = "$1"
shift
cd /
/usr/bin/tar -xkpf "$archive" "$@"
'''


def missing_x11():
    return [name for name, (path, _) in X11_SETS.items() if not Path(path).is_file()]


def desktop_capability():
    missing = missing_x11()
    for name, program in (("xbase", "xauth"), ("xserver", "Xvfb")):
        if name not in missing and not os.access("/usr/X11R7/bin/" + program, os.X_OK):
            missing.append(name)
    return capability("desktop.netbsd-x11", {"missing": []}, {"missing": missing}, not missing,
                      f"Install the matching NetBSD X11 sets or run Apply on {RELEASE} {ARCH} with xbase.")


def install_x11(identity, journal):
    changes = []
    if (identity.system, identity.release, identity.arch) != ("NetBSD", RELEASE, ARCH):
        return changes
    for name in missing_x11():
        path, members = X11_SETS[name]
        source = {"url": X11_URL + name + ".tar.xz", **NETBSD["x11"][name]}
        with tempfile.TemporaryDirectory(dir=journal) as scratch:
            with fetch_pinned(source, scratch).open("rb") as archive:
                subprocess.run([identity.sudo, "-n", "/bin/sh", "-c", INSTALL_X11, "netbsd-x11",
                                source["sha256"], *members], stdin=archive, capture_output=True, check=True, timeout=120)
        if not Path(path).is_file():
            raise RuntimeError("NetBSD X11 installation did not supply " + path)
        changes.append({"id": "netbsd-" + name, "owner": "root", "source": source, "status": "ready"})
    return changes


def prepare(identity, journal, *, apply):
    before = snapshot(identity)
    changes = install_x11(identity, journal) if apply else []
    if before != EXPECTED and apply:
        step = {"id": "netbsd-puffs", "owner": "root", "before": before, "requested": EXPECTED, "status": "started"}
        path = Path(journal) / "netbsd-puffs.json"
        atomic_json(path, step)
        observed = snapshot(identity, "apply")
        if observed != EXPECTED:
            raise RuntimeError("NetBSD puffs access differs from its managed setting")
        step.update(observed=observed, status="ready")
        atomic_json(path, step)
        changes.append(step)
        return changes, observed
    return changes, before
