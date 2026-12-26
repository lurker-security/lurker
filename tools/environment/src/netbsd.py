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
MIN_SOCKBUF = 4194304


def expected(login, group):
    return {"login": login, "private_group": True, "access_group": group, "usermount": "1", "at_boot": "1",
            "device_group": group, "device_mode": 0o660, "link_group": group, "link_mode": 0o770,
            "login_access": True, "sbmax_ready": True, "sbmax_at_boot_ready": True}


def required_settings(settings):
    required = expected(settings["login"], settings["access_group"] or "private group")
    if settings["login_access"] and not settings["link_group"].startswith("unmapped GID "):
        # A working native symlink needs no change. The device controls access.
        required.update(link_group=settings["link_group"], link_mode=settings["link_mode"])
    return required


def puffs_capability(settings):
    required = required_settings(settings)
    action = "Run ./tools/environment/lurker_env.py apply --host netbsd --repo . --commit HEAD from the Lurker checkout."
    if not settings["private_group"]:
        action = "Use a private primary group or an existing PUFFS group limited to the build login."
    return capability("setting.netbsd.puffs", required, settings, settings == required, action)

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
device = pathlib.Path('/dev/putter')
link = pathlib.Path('/dev/puffs')
config = pathlib.Path('/etc/sysctl.conf')


def private_group():
    memberships = os.getgrouplist(account.pw_name, account.pw_gid)
    for gid in (device.lstat().st_gid, account.pw_gid):
        if gid == 0 or gid not in memberships:
            continue
        try:
            group = grp.getgrgid(gid)
        except KeyError:
            continue
        if (set(group.gr_mem) <= {account.pw_name}
                and not any(user.pw_gid == gid and user.pw_name != account.pw_name for user in pwd.getpwall())):
            return group
    return None


def group_label(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return f'unmapped GID {gid}'


def observe():
    boot = {}
    if config.exists():
        for line in config.read_text().splitlines():
            key, separator, item = line.partition('#')[0].partition('=')
            if separator:
                boot[key.strip()] = item.strip()
    device_info = device.lstat()
    link_info = link.lstat()
    assert stat.S_ISCHR(device_info.st_mode) and device_info.st_uid == 0
    assert stat.S_ISLNK(link_info.st_mode) and os.readlink(link) == 'putter' and link_info.st_uid == 0
    group = private_group()
    access = subprocess.run(
        ['/bin/sh', '-c', 'test -r /dev/puffs && test -w /dev/puffs'],
        user=uid, group=account.pw_gid, extra_groups=os.getgrouplist(account.pw_name, account.pw_gid),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode == 0
    live = subprocess.check_output(['/sbin/sysctl', '-n', 'vfs.generic.usermount'], text=True).strip()
    return {
        'login': account.pw_name,
        'private_group': group is not None,
        'access_group': group.gr_name if group else None,
        'usermount': live,
        'at_boot': boot.get('vfs.generic.usermount'),
        'sbmax': int(subprocess.check_output(['/sbin/sysctl', '-n', 'kern.sbmax'])),
        'sbmax_at_boot': int(boot.get('kern.sbmax', 0)),
        'device_group': group_label(device_info.st_gid),
        'device_mode': stat.S_IMODE(device_info.st_mode),
        'link_group': group_label(link_info.st_gid),
        'link_mode': stat.S_IMODE(link_info.st_mode),
        'login_access': access,
    }


def apply_settings():
    current = observe()
    group = private_group()
    if not group:
        raise RuntimeError('NetBSD PUFFS requires a private build account group')
    if device.lstat().st_gid != group.gr_gid:
        os.chown(device, 0, group.gr_gid)
    if current['device_mode'] != 0o660:
        os.chmod(device, 0o660)
    if not observe()['login_access'] or current['link_group'].startswith('unmapped GID '):
        os.lchown(link, 0, group.gr_gid)
        os.lchmod(link, 0o770)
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


def desktop_capability(*, desktop=True):
    missing = [name for name in missing_x11() if desktop or name != "xserver"]
    programs = (("xbase", "xauth"), ("xserver", "Xvfb")) if desktop else ()
    for name, program in programs:
        if name not in missing and not os.access("/usr/X11R7/bin/" + program, os.X_OK):
            missing.append(name)
    return capability("desktop.netbsd-x11", {"missing": []}, {"missing": missing}, not missing,
                      f"Install the matching NetBSD X11 sets or run Apply on {RELEASE} {ARCH} with xbase.")


def install_x11(identity, journal, *, desktop=True):
    changes = []
    if (identity.system, identity.release, identity.arch) != ("NetBSD", RELEASE, ARCH):
        return changes
    for name in missing_x11():
        if name == "xserver" and not desktop:
            continue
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


def prepare(identity, journal, *, apply, desktop=False):
    before = snapshot(identity)
    changes = install_x11(identity, journal, desktop=desktop) if apply else []
    required = required_settings(before)
    if apply and before["private_group"] and before != required:
        step = {"id": "netbsd-puffs", "owner": "root", "before": before, "requested": required, "status": "started"}
        path = Path(journal) / "netbsd-puffs.json"
        atomic_json(path, step)
        observed = snapshot(identity, "apply")
        if observed["access_group"] != before["access_group"] or observed != required_settings(observed):
            raise RuntimeError("NetBSD puffs access differs from its managed setting")
        step.update(observed=observed, status="ready")
        atomic_json(path, step)
        changes.append(step)
        return changes, observed
    return changes, before
