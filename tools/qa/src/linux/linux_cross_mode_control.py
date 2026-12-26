"""Exercise ordinary VeraCrypt opens through both installed Linux CLI modes."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from .linux_userspace_mount import volume_sessions
from ..storage.storage_inventory import runtime_root


STEPS = (
    "fresh-veracrypt-file",
    "login-user-open-and-write",
    "privileged-reopen-and-read",
    "login-user-reopen-and-read",
    "login-user-unlock-without-mount",
    "concurrent-open-single-owner",
    "concurrent-owner-read",
    "all-owned-resources-closed",
)
PAYLOAD = b"Lurker cross-mode regular-file fixture\n"


def userspace_directory():
    return runtime_root("run") / "userspace"


def control_sessions(work, operation):
    from .fuse_mounts import payload_parent

    payload = work / "payload"
    if operation == "linux-cross-mode":
        source = payload / "volume.hc"
        return [(source, payload / "privileged"), (source, payload_parent(work) / "unprivileged")]
    directories = [payload / role for role in ("target", "control")] if operation == "linux-tagged-mount" else [payload]
    return [(directory / "volume.img", directory / "mnt") for directory in directories]


def mounts():
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        decoded = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[4])
        index = fields.index("-")
        yield Path(decoded), (int(fields[0]), fields[2], fields[index + 1], fields[index + 2], fields[5].split(","))


def mount_at(path):
    """Return the one native row for the exact case mountpoint."""
    rows = [row for target, row in mounts() if target == path]
    if len(rows) > 1:
        raise ValueError("case mountpoint has stacked native mounts")
    return rows[0] if rows else None


def prove_kernel_backing(source_info, mount_row, loop_records):
    """Correlate the native ext4 mount, device-mapper slave and source inode."""
    _, device, filesystem, provider, options = mount_row
    if filesystem != "ext4" or "rw" not in options:
        raise ValueError("expected one writable native ext4 mount")
    mapper = Path(provider).resolve(strict=True)
    if re.fullmatch(r"/dev/dm-[0-9]+", str(mapper)) is None:
        raise ValueError("native ext4 source is not a whole mapper")
    topology = Path("/sys/class/block") / mapper.name
    if (topology / "dev").read_text().strip() != device:
        raise ValueError("mount and mapper device numbers differ")
    slaves = tuple((topology / "slaves").iterdir())
    if len(slaves) != 1 or re.fullmatch(r"loop[0-9]+", slaves[0].name) is None:
        raise ValueError("native mapper does not have one whole loop slave")
    loop = "/dev/" + slaves[0].name
    source_device = str(os.major(source_info.st_dev)) + ":" + str(os.minor(source_info.st_dev))
    if len(loop_records) != 1:
        raise ValueError("file source does not have exactly one native loop")
    record = loop_records[0]
    if (record["name"] != loop or int(record["back-ino"]) != source_info.st_ino
            or record["back-maj:min"] != source_device or int(record["offset"]) != 0 or record["ro"] is not False):
        raise ValueError("native loop does not back the admitted writable image")
    return device, loop, source_device, source_info.st_ino


def prove_login_backing(source, claim, mount, row, sessions, loop_records, *, filesystem=None):
    if not row[2].startswith('fuse') or 'rw' not in row[4] or loop_records or len(sessions) != 1:
        raise ValueError('login-user mount requires one private FUSE session without a kernel loop')
    with sessions[0].open('rb') as stream:
        session = json.loads(stream.read(65536))
    raw_directory = sessions[0].parent / 'raw'
    raw = [native for target, native in mounts() if target.is_relative_to(raw_directory)]
    if (session['mountpoint'] != str(mount) or (session['source_device'], session['source_inode']) != claim
            or session['source'] != str(source) or session['filesystem_mount_id'] != row[0]
            or len(raw) != 1 or session['raw_mount_id'] != raw[0][0]
            or filesystem is not None and (session['filesystem'] != filesystem or session['readonly'] is not False
                                           or not raw[0][2].startswith('fuse') or 'rw' not in raw[0][4])):
        raise ValueError('login-user mount and raw session do not identify the original source')
    return row[0], raw[0][0], *claim


class CrossMode:
    def __init__(self, binary, sudo, losetup, directory, runtime):
        self.binary, self.sudo, self.losetup = binary, sudo, losetup
        self.directory, self.runtime = directory, runtime
        self.source, self.key = directory / "volume.hc", directory / "key.bin"
        self.mounts = {mode: directory / mode for mode in ("privileged", "unprivileged")}
        self.claim = None
        self.retained = False
        self.observations = {}
        self.race_outcome = {}
        self.failed_close = {}
        self.failed_open = None

    def command(self, action, mode, *arguments):
        prefix = [self.sudo, "-n", "--"] if mode == "privileged" else []
        return [*prefix, self.binary, action, "--method", "veracrypt", *map(str, arguments)]

    def run(self, argv):
        # Report only status and reviewed observations. Native output can include
        # private filenames and the candidate's terminal output.
        try:
            return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        except subprocess.TimeoutExpired:
            self.retained = True
            raise

    def initialize(self):
        for directory in (self.directory, self.runtime):
            info = directory.lstat()
            if (os.geteuid() == 0 or os.getuid() != os.geteuid() or not stat.S_ISDIR(info.st_mode)
                    or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid() or any(directory.iterdir())):
                raise ValueError("cross-mode test requires empty login-owned directories")
        with self.key.open("xb") as stream:
            stream.write(os.urandom(32))
        for mount in self.mounts.values():
            mount.mkdir(mode=0o700)
        result = self.run(self.command("create", "unprivileged", "--filesystem", "ext4", "--key-file",
                                       self.key, self.source, "--size=512MiB"))
        info = self.source.lstat() if result.returncode == 0 else None
        if (info is None or info.st_mode != stat.S_IFREG | 0o600 or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_size != 512 * 1024**2):
            return False
        self.claim = info.st_dev, info.st_ino
        return self.closed()

    def loop_records(self):
        result = self.run([self.sudo, "-n", self.losetup, "--list", "--json", "--output",
                           "NAME,BACK-INO,BACK-MAJ:MIN,OFFSET,RO", "--associated", str(self.source)])
        if result.returncode != 0:
            raise ValueError("native loop inventory did not complete")
        return json.loads(result.stdout)["loopdevices"]

    def login_sessions(self):
        return volume_sessions(userspace_directory(), self.source, self.mounts.get("unprivileged"), identity=self.claim)

    def identify(self, mode):
        mount = self.mounts[mode]
        info, row = self.source.lstat(), mount_at(mount)
        if self.claim != (info.st_dev, info.st_ino) or row is None:
            raise ValueError("native mount does not belong to its original VeraCrypt file")
        if mode == "privileged":
            return row[0], prove_kernel_backing(info, row, self.loop_records())
        return prove_login_backing(self.source, self.claim, mount, row, self.login_sessions(), self.loop_records())

    def closed(self):
        roots = (self.runtime, self.directory, *self.mounts.values())
        return (not any(path.is_relative_to(root) for path, _ in mounts() for root in roots)
                and not self.login_sessions() and not self.loop_records())

    def mount_argv(self, mode):
        return self.command("mount", mode, "--key-file", self.key, self.source, self.mounts[mode])

    def payload(self, mode, *, write=False, content=PAYLOAD):
        reference = self.identify(mode)
        flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
        descriptor = os.open(self.mounts[mode], flags)
        try:
            fdinfo = Path("/proc/self/fdinfo", str(descriptor)).read_text().splitlines()
            if [line.split()[1] for line in fdinfo if line.startswith("mnt_id:")] != [str(reference[0])]:
                raise ValueError("payload directory is outside the admitted mount")
            flags = os.O_NOFOLLOW | (os.O_WRONLY | os.O_CREAT | os.O_EXCL if write else os.O_RDONLY)
            file = os.open("payload.txt", flags, 0o600, dir_fd=descriptor)
            with os.fdopen(file, "wb" if write else "rb") as stream:
                if write:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                    matched = True
                else:
                    matched = stream.read(len(content) + 1) == content
            verified = matched and self.identify(mode) == reference
            if verified:
                self.observations["payload-" + str(len(self.observations) + 1)] = {"mode": mode, "identity": reference}
            return verified
        finally:
            os.close(descriptor)

    def close(self, mode):
        reference = self.identify(mode)
        result = self.run(self.command("close", mode, self.mounts[mode]))
        if result.returncode == 0 and self.closed():
            return True
        self.failed_close = dict(mode=mode, exit=result.returncode, identity=reference)
        return False

    def finish_login_close(self, reference):
        """Close a verified raw mount after unlock or partial filesystem close."""
        unlock = reference is None
        target = self.mounts["unprivileged"]
        info = self.source.lstat()
        sessions = self.login_sessions()
        if (len(sessions) != 1 or sessions[0].resolve(strict=True) != sessions[0]
                or (not unlock and reference[2:] != self.claim) or self.claim != (info.st_dev, info.st_ino)
                or info.st_mode != 0o100600 or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_size != 512 * 1024**2 or self.loop_records()):
            raise ValueError("The original VeraCrypt source changed.")
        path = sessions[0]
        record = path.lstat()
        if (record.st_mode != 0o100600 or record.st_uid != os.getuid()
                or record.st_nlink != 1 or record.st_size > 65536):
            raise ValueError("The login session record changed.")
        session = json.loads(path.read_bytes())
        if unlock:
            reference = (None, session["raw_mount_id"])
        expected = dict(source=str(self.source), source_device=info.st_dev, source_inode=info.st_ino,
                        mountpoint=str(path.parent.parent / "unmounted" if unlock else target),
                        filesystem_mount_id=reference[0], raw_mount_id=reference[1],
                        filesystem=None if unlock else "ext4", owner_uid=os.getuid(), provider="veracrypt4", readonly=False)
        raw = path.parent / "raw/.veracrypt_aux_mnt1"

        def remaining():
            return [(p, r) for p, r in mounts() if p.is_relative_to(self.directory.parent)
                    or p.is_relative_to(path.parent) or p.is_relative_to(target)]

        active = remaining()
        if (any(session[name] != value for name, value in expected.items()) or session["readonly"] is not False
                or (unlock and session["process"] is not None)
                or len(active) != 1 or active[0][0] != raw or active[0][1][0] != reference[1]
                or active[0][1][2] != "fuse.veracrypt" or "rw" not in active[0][1][4]
                or target.lstat().st_mode != 0o40700 or target.lstat().st_uid != os.getuid()):
            raise ValueError("The remaining mount differs from the recorded login session.")
        result = self.run(self.command("close", "unprivileged", self.source if unlock else target))
        return (result.returncode == 0 and not remaining() and self.source.lstat()[:7] == info[:7]
                and self.closed())

    def sequential(self, mode, *, write=False, unlock=False):
        from ..interfaces.product_errors import error_terms

        argv = (self.command("open", mode, "--mode", mode, "--no-mount", "--key-file", self.key, self.source)
                if unlock else self.mount_argv(mode))
        status = self.run(argv)
        if status.returncode != 0:
            self.failed_open = dict(mode=mode, exit=status.returncode,
                                    error_terms=error_terms(status.stdout + b"\n" + status.stderr))
            return False
        if unlock:
            return self.finish_login_close(None)
        matched = self.payload(mode, write=write)
        return self.close(mode) and matched

    def race(self):
        children = []
        try:
            # A worker can inherit a descriptor. Do not wait for EOF on a pipe.
            with tempfile.TemporaryFile(dir=self.runtime) as root, tempfile.TemporaryFile(dir=self.runtime) as login:
                logs = {"privileged": root, "unprivileged": login}
                for mode, log in logs.items():
                    children.append(subprocess.Popen(self.mount_argv(mode), stdin=subprocess.DEVNULL,
                                                     stdout=log, stderr=subprocess.STDOUT))
                simultaneous = all(child.poll() is None for child in children)
                statuses = {mode: child.wait(timeout=120) for mode, child in zip(logs, children)}
                conflict = []
                for mode, log in logs.items():
                    if statuses[mode] == 1:
                        log.seek(0)
                        output = log.read(16384)
                        if (b"Container is already in use" in output
                                or b"Container is already attached to a kernel loop device" in output):
                            conflict.append(mode)
        except (OSError, subprocess.TimeoutExpired):
            self.retained = any(child.poll() is None for child in children)
            return None
        opened = [mode for mode, path in self.mounts.items() if mount_at(path) is not None]
        winners = [mode for mode, status in statuses.items() if status == 0]
        self.race_outcome = {"overlap_observed": simultaneous, "exits": statuses, "open_modes": opened,
                             "conflict_refusal": conflict}
        if len(opened) == 1 and opened == winners:
            if simultaneous and len(conflict) == 1:
                return opened[0]
            # Verify and close a single owner even when the refusal check fails.
            self.close(opened[0])
        return None

    def check(self):
        yield self.initialize()
        yield self.sequential("unprivileged", write=True)
        yield self.sequential("privileged")
        yield self.sequential("unprivileged")
        yield self.sequential("unprivileged", unlock=True)
        winner = self.race()
        yield winner is not None
        yield self.payload(winner)
        yield self.close(winner)

    def safe_fixture_cleanup(self):
        """Retain resources when authority is uncertain. Never force a close."""
        if self.retained:
            return False
        if self.claim is None:
            roots = (self.runtime, self.directory, *self.mounts.values())
            return (not any(path.is_relative_to(root) for path, _ in mounts() for root in roots)
                    and not self.login_sessions() and not os.path.lexists(self.source))
        if self.closed():
            return True
        if self.failed_close.get("mode") == "unprivileged":
            # Cleanup cannot change the failed close assertion.
            self.failed_close["released"] = self.finish_login_close(self.failed_close["identity"])
            return self.failed_close["released"]
        return False


def main():
    binary, sudo, losetup, directory, runtime = sys.argv[1:]
    os.umask(0o077)
    from .fuse_mounts import payload_parent
    case = CrossMode(binary, sudo, losetup, Path(directory), Path(runtime))
    case.mounts["unprivileged"] = payload_parent(case.directory.parent) / "unprivileged"
    facts = {}
    try:
        for name, passed in zip(STEPS, case.check()):
            facts[name] = passed
            if not passed:
                break
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        facts[STEPS[len(facts)]] = False
    try:
        cleanup_allowed = case.safe_fixture_cleanup()
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        cleanup_allowed = False
    observation = dict(facts=facts, ownership=case.observations, race=case.race_outcome, cleanup_allowed=cleanup_allowed)
    if case.failed_open:
        observation["failed_open"] = case.failed_open
    if case.failed_close:
        observation["failed_close"] = case.failed_close
    print(json.dumps(observation))


if __name__ == "__main__":
    main()
