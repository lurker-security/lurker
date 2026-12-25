"""Check owner and unrelated-account access on a reopened Linux mount."""

from contextlib import ExitStack
import errno
import os
from pathlib import Path
import pwd
import stat

from lurker_lab.suites.bundles import load_json
from .linux_guard import root_path
from .linux_ntfs_identity import NTFS_MOUNTS
from .linux_state import linux_mount_type
from lurker_lab.suites.storage.payload_files import PAYLOAD_DIRECTORY, PayloadDirectory
from lurker_lab.suites.storage.payload_spec import payload_expectations


# Run under the native 'nobody' account. A successful parent traversal makes
# the subsequent permission results observations of the mounted filesystem.
UNRELATED_ACCESS = r"""
import json
import os
from pathlib import Path
import sys

mount = Path(sys.argv[1])
if len(sys.argv) == 4 and sys.argv[3] == 'inherited-parent':
    if os.getcwd() != str(mount.parent):
        raise ValueError('unrelated caller did not inherit the assigned test parent')
    descriptor = os.open('traversal-control', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if os.read(descriptor, 64) != b'Lurker traversal control\n':
            raise ValueError('unrelated caller did not read the parent traversal control')
    finally:
        os.close(descriptor)
else:
    os.chdir(mount.parent)
payload_directory = mount.name + '/' + sys.argv[2]
page = payload_directory + '/page.txt'
common = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
observations = {}
for label, target, flags in (
    ('open-root', mount.name, os.O_RDONLY | os.O_DIRECTORY),
    ('open-payload-directory', payload_directory, os.O_RDONLY | os.O_DIRECTORY),
    ('open-page-read', page, os.O_RDONLY),
    ('open-page-write', page, os.O_WRONLY),
):
    try:
        descriptor = os.open(target, flags | common)
    except OSError as error:
        observations[label] = error.errno
    else:
        os.close(descriptor)
        observations[label] = 0
print(json.dumps({
    'parent': os.getcwd(), 'namespace': os.readlink('/proc/self/ns/mnt'),
    'uid': os.getuid(), 'euid': os.geteuid(), 'gid': os.getgid(), 'egid': os.getegid(),
    'groups': os.getgroups(), 'observations': observations,
}, sort_keys=True))
"""

ACTIONS = {"open-root", "open-payload-directory", "open-page-read", "open-page-write"}


def unrelated_access_denied(value, account, mount, owner_uid, owner_gid):
    if not isinstance(value, dict) or set(value) != {
        "parent", "namespace", "uid", "euid", "gid", "egid", "groups", "observations",
    }:
        return False
    actions = value["observations"]
    return (
        value["parent"] == str(Path(mount["mountpoint"]).parent)
        and value["namespace"] == mount["namespace"]
        and account.pw_uid not in {0, owner_uid}
        and account.pw_gid not in {0, owner_gid}
        and type(value["uid"]) is int and type(value["euid"]) is int
        and value["uid"] == value["euid"] == account.pw_uid
        and type(value["gid"]) is int and type(value["egid"]) is int
        and value["gid"] == value["egid"] == account.pw_gid
        and isinstance(value["groups"], list)
        and all(type(group) is int for group in value["groups"])
        and value["groups"] in ([], [account.pw_gid])
        and isinstance(actions, dict) and actions.keys() == ACTIONS
        and all(type(error) is int and error in {errno.EACCES, errno.EPERM}
                for error in actions.values())
    )


def unrelated_account():
    account = pwd.getpwnam("nobody")
    if (account.pw_uid in {0, os.getuid()} or account.pw_gid in {0, os.getgid(), *os.getgroups()}):
        raise ValueError("Linux access check requires an unprivileged account with distinct UID and GID")
    return account


DROP_LOGIN_PRIVILEGES = r"""
import ctypes as c
import os
import sys

uid, gid = map(int, sys.argv[1:3])
if os.geteuid() != 0 or min(uid, gid) <= 0:
    raise ValueError('Login probe requires root and a non-root target identity')
prctl = c.CDLL(None, use_errno=True).prctl
prctl.restype = c.c_int
prctl.argtypes = [c.c_int, c.c_ulong, c.c_ulong, c.c_ulong, c.c_ulong]
if prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
    raise OSError(c.get_errno(), 'Could not disable new privileges')
os.setgroups([])
os.setresgid(gid, gid, gid)
os.setresuid(uid, uid, uid)
if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid) or os.getgroups():
    raise ValueError('Linux access probe did not drop all administrator privileges')
os.execv(sys.executable, [sys.executable, *sys.argv[3:]])
"""


def unrelated_command(sudo, python, account, *paths):
    launcher = [sudo, '-n', '--']
    identity = [str(account.pw_uid), str(account.pw_gid)]
    probe = ['-I', '-S', '-B', '-c', UNRELATED_ACCESS, *map(str, paths)]
    setpriv = '/usr/bin/setpriv'
    if os.path.lexists(setpriv):
        tool = root_path(setpriv)
        if not os.access(tool, os.X_OK):
            raise ValueError('The installed setpriv command is not executable')
        return [*launcher, str(tool), '--reuid', identity[0], '--regid', identity[1],
                '--clear-groups', '--no-new-privs', '--', python, *probe]
    protected_python = str(root_path(python, single=False))
    return [*launcher, protected_python, '-I', '-S', '-B', '-c', DROP_LOGIN_PRIVILEGES, *identity, *probe]


def verify_reopened_access(case, fixture, account, *, filesystem="ufs2", phase="verify"):
    admitted_phases = ("write", "append", "verify") if filesystem == "ntfs" else ("verify",)
    native_filesystem = linux_mount_type(filesystem)
    if (filesystem not in {"ufs1", "ufs2", "btrfs", "ext4", "xfs", "ntfs", "exfat", "fat32", "hammer2", "zfs", "apfs"} or phase not in admitted_phases
            or fixture.state["status"] != "open" or fixture.state["next_phase"] != ("write", "append", "verify").index(phase)
            or (filesystem == 'ufs2' and fixture.identity.host_id != 'opensuse'
                and case.recipe.get('operation') not in {'linux-ufs2-namespace', 'linux-luks-device'})
            or filesystem == 'ufs2' and fixture.state['current_chain']['mount']['filesystem'] not in {'fuse', 'fuse.ufs'}
            or filesystem == "ntfs" and fixture.state["current_chain"]["mount"]["filesystem"] not in NTFS_MOUNTS.values()
            or filesystem not in {"ufs2", "ntfs"} and fixture.state["current_chain"]["mount"]["filesystem"] != native_filesystem):
        raise ValueError("Linux access check requires its original open filesystem and phase")

    owner_uid, owner_gid = fixture.identity.uid, fixture.claim["gid"]
    stage = phase if filesystem == "ntfs" else "reopened"
    owner_assertion = f"{stage}-{filesystem}-owner-access"
    unrelated_assertion = f"{stage}-{filesystem}-unrelated-access-denied"
    owner_log, unrelated_log = f"{stage}-owner-access", f"{stage}-unrelated-access"
    with ExitStack() as descriptors:
        try:
            guard = descriptors.enter_context(fixture.mount_guard())
            mount = guard.check(writable=True)
            root_path(Path(guard.path).parent, directory=True)
            payload = PayloadDirectory(guard)
            descriptors.callback(payload.close)
            _, page = payload.read("page.txt")
            meta = payload.check(writable=True)
        except (OSError, ValueError) as error:
            case.add_evidence(owner_log, {"error": str(error)})
            case.check(owner_assertion, False)
            return
        case.add_evidence(owner_log, {"mount": mount, "directory": meta, "page": page})
        expected = payload_expectations(phase)["page.txt"]
        # FAT and NTFS-3G can project owner execute through the mount mask.
        projected = filesystem in {"exfat", "fat32"} or (filesystem == "ntfs" and mount["filesystem"] == "fuseblk")
        private_file_modes = {0o600, 0o700} if projected else {0o600}
        case.check(
            owner_assertion,
            os.getuid() == os.geteuid() == owner_uid
            and os.getgid() == os.getegid() == owner_gid
            and all(item["uid"] == owner_uid and item["gid"] == owner_gid
                    for item in (mount["root"], meta, page))
            and stat.S_IMODE(mount["root"]["mode"]) == stat.S_IMODE(meta["mode"]) == 0o700
            and stat.S_IMODE(page["mode"]) in private_file_modes
            and all(page[key] == expected[key] for key in ("bytes", "sha256")),
        )
        try:
            argv = unrelated_command(fixture.identity.sudo, fixture.python, account, guard.path, PAYLOAD_DIRECTORY)
            label = f"unrelated-{filesystem}-{phase}-access" if filesystem == "ntfs" else f"unrelated-{filesystem}-access"
            operation = case.operation(label, argv, case.work, fixture.environment,
                                       timeout_seconds=30)
        except (OSError, ValueError) as error:
            case.add_evidence(unrelated_log, {"error": str(error)})
            case.check(unrelated_assertion, False)
            return
        observed = None
        if operation["status"] == "completed" and operation["exit"] == 0 and not case.retained:
            try:
                with Path(operation["log"]).open("rb") as stream:
                    packet = stream.read(4097)
                if len(packet) <= 4096:
                    observed = load_json(packet)
                    guard.check(writable=True)
            except (OSError, ValueError):
                observed = None
        case.add_evidence(unrelated_log, {"observed": observed})
        case.check(
            unrelated_assertion,
            unrelated_access_denied(observed, account, mount, owner_uid, owner_gid),
            argv=operation["argv"], exit_value=operation["exit"],
            duration_ms=operation["duration_ms"], log=operation["published_log"],
            failure_reason="timeout" if case.retained else "assertion",
        )
