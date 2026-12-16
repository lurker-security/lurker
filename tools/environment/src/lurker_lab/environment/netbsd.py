"""Prepare puffs access and the socket buffers required by libperfuse."""

import json
from pathlib import Path

from lurker_lab.common.records import atomic_json
from .packages import command


NATIVE_PYTHON = "/usr/pkg/bin/python3.14"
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


def observe():
    group = next((entry for entry in grp.getgrall() if entry.gr_name == group_name), None)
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
        'device_group': grp.getgrgid(device_info.st_gid).gr_name,
        'device_mode': stat.S_IMODE(device_info.st_mode),
        'link_group': grp.getgrgid(link_info.st_gid).gr_name,
        'link_mode': stat.S_IMODE(link_info.st_mode),
        'member': bool(group and group.gr_gid in os.getgrouplist(account.pw_name, account.pw_gid)),
        'login_access': access,
    }


def apply_settings():
    assert stat.S_ISCHR(device.stat().st_mode) and device.stat().st_uid == 0
    assert link.is_symlink() and os.readlink(link) == 'putter' and link.lstat().st_uid == 0
    if group_name not in {entry.gr_name for entry in grp.getgrall()}:
        subprocess.run(['/usr/sbin/groupadd', group_name], check=True, capture_output=True)
    group = grp.getgrnam(group_name)
    old_groups = set(os.getgrouplist(account.pw_name, account.pw_gid))
    if group.gr_gid not in old_groups:
        names = {grp.getgrgid(gid).gr_name for gid in old_groups} | {group_name}
        subprocess.run(['/usr/sbin/usermod', '-G', ','.join(sorted(names)), account.pw_name],
                       check=True, capture_output=True)
        assert old_groups <= set(os.getgrouplist(account.pw_name, account.pw_gid))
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
    result = command([identity.sudo, "-n", NATIVE_PYTHON, "-I", "-S", "-c", SETTINGS, action, str(identity.uid),
                      str(MIN_SOCKBUF)])
    state = json.loads(result.stdout)
    for name in ("sbmax", "sbmax_at_boot"):
        state[name + "_ready"] = state.pop(name) >= MIN_SOCKBUF
    return state


def prepare(identity, journal, *, apply):
    before = snapshot(identity)
    changes = []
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
