"""Exercise ordinary VeraCrypt opens through both installed Linux CLI modes."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


STEPS = (
    "fresh-veracrypt-file",
    "login-user-open-and-write",
    "privileged-reopen-and-read",
    "login-user-reopen-and-read",
    "concurrent-open-single-owner",
    "concurrent-owner-read",
    "all-owned-resources-closed",
)
PAYLOAD = b"Lurker cross-mode regular-file fixture\n"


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


def prove_kernel_backing(source_info, mount_row, loop_records, *, btrfs_uuid=None):
    """Correlate the held filesystem, whole mapper, loop and original source."""
    _, device, filesystem, provider, options = mount_row
    expected = "ext4" if btrfs_uuid is None else "btrfs"
    if filesystem != expected or "rw" not in options or "ro" in options:
        raise ValueError("expected one writable native " + expected + " mount")
    mapper = Path(provider).resolve(strict=True)
    if re.fullmatch(r"/dev/dm-[0-9]+", str(mapper)) is None:
        raise ValueError("native source is not a whole mapper")
    topology = Path("/sys/class/block") / mapper.name
    if btrfs_uuid is not None:
        # Btrfs mountinfo can contain an anonymous device number. Match the
        # UUID from the held root to its sole registered block device.
        import uuid
        if str(uuid.UUID(btrfs_uuid)) != btrfs_uuid:
            raise ValueError("invalid Btrfs filesystem identifier")
        devices = Path("/sys/fs/btrfs") / btrfs_uuid / "devices"
        if [item.resolve(strict=True) for item in devices.iterdir()] != [topology.resolve(strict=True)]:
            raise ValueError("Btrfs does not use the one expected mapper")
        block = mapper.stat()
        if not stat.S_ISBLK(block.st_mode):
            raise ValueError("Btrfs mapper is not a block device")
        device = f"{os.major(block.st_rdev)}:{os.minor(block.st_rdev)}"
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
        # Both contenders get a private mountpoint inside the admitted runtime.
        # The encrypted file and credential remain on the assigned work volume.
        self.mounts = {mode: runtime / mode for mode in ("privileged", "unprivileged")}
        self.allocated = {}
        self.claim = None
        self.retained = False
        self.observations = {}
        self.race_outcome = {}

    def command(self, action, mode, *arguments):
        # Both product routes start as the same login user. Only the independent
        # read-only loop inventory receives the observer's authority.
        return [self.binary, action, "--method", "veracrypt", "--mode", mode, *map(str, arguments)]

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
            stream.write(b'\0\n' + os.urandom(30))
        for mount in self.mounts.values():
            mount.mkdir(mode=0o700)
            self.allocated[mount] = mount.lstat()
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
        return list((self.runtime / ("lurker-userspace-" + str(os.getuid()))).glob("volume-*/session.json"))

    def identify(self, mode):
        mount = self.mounts[mode]
        info, row = self.source.lstat(), mount_at(mount)
        if self.claim != (info.st_dev, info.st_ino) or row is None:
            raise ValueError("native mount does not belong to its original VeraCrypt file")
        if mode == "privileged":
            return row[0], prove_kernel_backing(info, row, self.loop_records())
        return prove_login_backing(self.source, self.claim, mount, row, self.login_sessions(), self.loop_records())

    def closed(self):
        return (not any(path.is_relative_to(self.runtime) or path.is_relative_to(self.directory) for path, _ in mounts())
                and not self.login_sessions()
                and not self.loop_records())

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
        self.identify(mode)
        result = self.run(self.command("unmount", mode, self.mounts[mode]))
        return result.returncode == 0 and self.closed()

    def sequential(self, mode, *, write=False):
        status = self.run(self.mount_argv(mode))
        if status.returncode != 0:
            return False
        matched = self.payload(mode, write=write)
        return self.close(mode) and matched

    def race(self):
        children = []
        try:
            for mode in self.mounts:
                children.append(subprocess.Popen(self.mount_argv(mode), stdin=subprocess.DEVNULL,
                                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            simultaneous = all(child.poll() is None for child in children)
            statuses = {mode: child.wait(timeout=120) for mode, child in zip(self.mounts, children)}
        except (OSError, subprocess.TimeoutExpired):
            self.retained = any(child.poll() is None for child in children)
            return None
        opened = [mode for mode, path in self.mounts.items() if mount_at(path) is not None]
        winners = [mode for mode, status in statuses.items() if status == 0]
        self.race_outcome = {"overlap_observed": simultaneous, "exits": statuses, "open_modes": opened}
        return opened[0] if simultaneous and len(opened) == 1 and opened == winners and min(statuses.values()) == 0 else None

    def check(self):
        yield self.initialize()
        yield self.sequential("unprivileged", write=True)
        yield self.sequential("privileged")
        yield self.sequential("unprivileged")
        winner = self.race()
        yield winner is not None
        yield self.payload(winner)
        yield self.close(winner)

    def safe_fixture_cleanup(self):
        """Retain resources when authority is uncertain. Never force a close."""
        if self.retained:
            return False
        if self.claim is None:
            if (any(path.is_relative_to(self.runtime) or path.is_relative_to(self.directory) for path, _ in mounts())
                    or self.login_sessions() or os.path.lexists(self.source)):
                return False
        elif not self.closed():
            return False
        for mount, original in self.allocated.items():
            if not os.path.lexists(mount):
                return False
            info = mount.lstat()
            if (not os.path.samestat(info, original) or info.st_mode != 0o40700
                    or info.st_uid != os.getuid() or any(mount.iterdir())):
                return False
        for mount in self.allocated:
            mount.rmdir()
        return True


def main():
    binary, sudo, losetup, directory, runtime = sys.argv[1:]
    os.umask(0o077)
    case = CrossMode(binary, sudo, losetup, Path(directory), Path(runtime))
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
    print(json.dumps({"facts": facts, "ownership": case.observations, "race": case.race_outcome,
                      "cleanup_allowed": cleanup_allowed}))


if __name__ == "__main__":
    main()
