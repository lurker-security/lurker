"""Check one installed LUKS transport against independent stock dm-crypt.

Run as the login user on an assigned disposable Linux guest. Each invocation
needs a fresh empty private work directory. No existing volume is accepted.
Only the reference mapping, reference I/O and reference inspection use sudo.
Output is one redacted JSON object. Exit 0 PASS, 1 FAIL, 2 ERROR, 3 BLOCKED.
"""
import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import resource
import secrets
import shutil
import stat
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

SIZE = 128 * 1024**2
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
VERSION = b"lurker-luks-2\n"
EXIT = {"PASS": 0, "FAIL": 1, "ERROR": 2, "BLOCKED": 3}


class Check(Exception):
    def __init__(self, reason, status="FAIL"):
        self.reason, self.status = reason, status


def require(ok, reason, status="FAIL"):
    if not ok:
        raise Check(reason, status)


def present(path):
    # A denied or failed identity check is not evidence of release.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def trusted(path):
    try:
        path = Path(path).resolve(strict=True)
    except FileNotFoundError:
        raise Check("missing-executable", "BLOCKED") from None
    for part in [path, *path.parents]:
        info = part.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022, "unsafe-executable", "BLOCKED")
    require(path.is_file() and os.access(path, os.X_OK), "missing-executable", "BLOCKED")
    return path


def command(*argv, data=b"", status="ERROR"):
    result = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=ENV, timeout=120, check=False)
    require(result.returncode == 0, "command-failed", status)
    return result.stdout


def kdf(method, cipher):
    cost = ["-i", "10000" if cipher == "serpent" else "5000"]
    if method == "luks1":
        return ["--pbkdf", "pbkdf2", *cost]
    memory = "2097152" if cipher == "serpent" else "1048576"
    parallel = [] if cipher == "aes" else ["--pbkdf-parallel", "4"]
    return ["--pbkdf", "argon2id", "--pbkdf-memory", memory, *parallel, *cost]


def format_args(method, cipher, unit):
    require(method in ("luks1", "luks2") and cipher in ("aes", "serpent", "twofish")
            and unit in ((512,) if method == "luks1" else (512, 4096)), "invalid-profile", "ERROR")
    # Explicit geometry exercises imports too, including 512-byte LUKS2 Twofish.
    options = ["--hash", "sha512"] if method == "luks1" else ["--sector-size", str(unit)]
    return ["luksFormat", "--batch-mode", "--type", method, "-c", cipher + "-xts-plain64",
            "-s", "512", *kdf(method, cipher), *options, "--use-urandom", "--key-file", "-"]


def metadata(raw, method, cipher, unit):
    """Project stock luksDump output onto non-secret costs and geometry only."""
    if method == "luks1":
        text = raw.decode("ascii")
        fields = dict(re.findall(r"^(Version|Cipher name|Cipher mode|Payload offset|Hash spec|MK bits):"
                                 r"[ \t]+([^\r\n]+)", text, re.MULTILINE))
        require(fields["Version"] == "1" and fields["Cipher name"] == cipher
                and fields["Cipher mode"] == "xts-plain64" and fields["MK bits"] == "512"
                and fields["Hash spec"] == "sha512" and unit == 512, "luks1-profile")
        slots = re.findall(r"^Key Slot ([0-7]): ENABLED\s*\n[ \t]+Iterations:[ \t]+([0-9]+)", text, re.MULTILINE)
        require([slot for slot, _ in slots] == ["0", "1"]
                and all(int(cost) >= 100000 for _, cost in slots)
                and sum(int(cost) for _, cost in slots) <= 64000000, "luks1-costs")
        costs = [{"type": "pbkdf2", "hash": "sha512", "iterations": int(n)} for _, n in slots]
        offset = 512 * int(fields["Payload offset"])
        header = None
    else:
        data = json.loads(raw)
        require(set(data["segments"]) == {"0"} and not data["tokens"]
                and set(data["keyslots"]) == {"0", "1"} and set(data["digests"]) == {"0"}
                and sorted(data["digests"]["0"]["keyslots"]) == ["0", "1"]
                and data["digests"]["0"]["segments"] == ["0"], "luks2-binding")
        segment = data["segments"]["0"]
        require(segment["type"] == "crypt" and segment["size"] == "dynamic"
                and segment["iv_tweak"] == "0" and segment["sector_size"] == unit
                and segment["encryption"] == cipher + "-xts-plain64", "luks2-profile")
        offset = int(segment["offset"])
        header = int(data["config"]["json_size"]) + 4096
        require(header == 16384 and 2 * header + int(data["config"]["keyslots_size"]) == offset,
                "luks2-extent")
        costs = []
        for index in ("0", "1"):
            slot = data["keyslots"][index]
            params = slot["kdf"]
            require(slot["type"] == "luks2" and slot["key_size"] == 64 and params["type"] == "argon2id"
                    and all(type(params[key]) is int for key in ("time", "memory", "cpus"))
                    and 4 <= params["time"] <= 128 and 1 <= params["cpus"] <= 4
                    and params["memory"] == (2097152 if cipher == "serpent" else 1048576),
                    "luks2-costs")
            costs.append({k: params[k] for k in ("type", "time", "memory", "cpus")})
        require(sum(slot["time"] * slot["memory"] for slot in costs) <= 128 * 1024**2, "luks2-work")
    require(offset == (2 if method == "luks1" else 16) * 1024**2 and offset % unit == 0,
            "payload-extent")
    return offset, header, costs


def verify_user(pid):
    fields = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
    require(os.getuid() != 0 and fields["Uid"].split() == [str(os.getuid())] * 4
            and fields["Gid"].split() == [str(os.getgid())] * 4
            and all(int(fields[key], 16) == 0 for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")),
            "unexpected-worker-authority")
    if pid != "self":
        require(fields["NoNewPrivs"].strip() == "1" and fields["Seccomp"].strip() == "2",
                "worker-restrictions-absent")


def mount_id(raw, access):
    rows = []
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = line.split(b" - ", 1)
        fields = left.split()
        target = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), fields[4])
        if target != os.fsencode(raw):
            continue
        fs, name, options = right.decode("ascii").split()
        opts = set(options.split(","))
        require(fs == "fuse.lurker-luks" and name == "lurker-luks" and fields[3] == b"/"
                and {access, "nosuid", "nodev", "noexec"} <= set(fields[5].decode().split(","))
                and f"user_id={os.getuid()}" in opts and not {"allow_root", "allow_other"} & opts,
                "unsafe-fuse-mount")
        rows.append((fields[0], fields[2]))
    require(len(rows) <= 1, "stacked-fuse-mount")
    return rows[0] if rows else None


def marker(path, expected):
    info = path.lstat()
    require(info.st_uid == os.getuid() and info.st_mode == stat.S_IFREG | 0o600
            and info.st_nlink == 1 and info.st_size == len(expected)
            and path.read_bytes() == expected, "invalid-provider-acknowledgment")


def check_exit(code, output, refuse, stale):
    if refuse:
        reason = b"source unavailable, changed or in use" if stale else b"unlock refused"
        require(code == 1 and output == b"lurker-luks: " + reason + b"\n", "unexpected-refusal")
    else:
        require(code == 0 and not output, "provider-close-failed")


def identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink, info.st_size)


def digest(fd, length):
    value = hashlib.sha256()
    for offset in range(0, length, 1024**2):
        size = min(length - offset, 1024**2)
        block = os.pread(fd, size, offset)
        require(len(block) == size, "short-source-read")
        value.update(block)
    return value.digest()


def windows(size, unit):
    """Four disjoint three-unit windows, including both ends and adjacent units."""
    n = size // unit
    require(unit in (512, 4096) and size % unit == 0 and n >= 64, "window-geometry")
    positions = (0, 4 + secrets.randbelow(n // 2 - 7), n // 2, n - 3)
    return {position * unit: os.urandom(3 * unit) for position in positions}


def verify_reads(fd, samples, unit, size):
    for offset, expected in samples.items():
        require(os.pread(fd, len(expected), offset) == expected, "kernel-to-provider")
        require(os.pread(fd, 44, offset + unit - 20) == expected[unit-20:unit+24], "partial-read")
    require(os.pread(fd, 2, size - 1) == samples[size - 3 * unit][-1:]
            and os.pread(fd, 1, size) == b"", "payload-end")


def rewrite(fd, samples, unit):
    """Mix aligned and sub-sector writes while keeping both neighboring margins."""
    def write(part):
        start, data = part
        require(os.pwrite(fd, data, offset + start) == len(data), "short-provider-write")

    with ThreadPoolExecutor(max_workers=4) as pool:
        for offset, original in samples.items():
            expected = bytearray(original)
            parts = [(unit - 11, os.urandom(39)), (unit + 90, os.urandom(61)),
                     (unit + 205, os.urandom(97)), (2 * unit, os.urandom(unit))]
            list(pool.map(write, parts))
            for start, data in parts:
                expected[start:start+len(data)] = data
            if offset == 0:
                write((0, b"\xa5"))
                expected[0] = 0xa5
            samples[offset] = bytes(expected)
    os.fsync(fd)


def loop_matches(record, source, loop):
    return (record["name"] == "/dev/" + loop and record["autoclear"] is True and record["ro"] is False
            and int(record["offset"]) == int(record["sizelimit"]) == 0
            and int(record["back-ino"]) == source.st_ino
            and record["back-maj:min"] == f"{os.major(source.st_dev)}:{os.minor(source.st_dev)}")


def mount_parent(work, runtime):
    # Keep ciphertext in the assigned scratch space. Ubuntu confines
    # fusermount3 to specific trees including the caller's runtime directory.
    try:
        entry = runtime.lstat()
    except FileNotFoundError:
        return work
    require(entry.st_mode == stat.S_IFDIR | 0o700 and entry.st_uid == os.getuid()
            and runtime.resolve(strict=True) == runtime, "unsafe-user-runtime", "BLOCKED")
    return runtime


class Probe:
    def __init__(self, args, report):
        self.args, self.report = args, report
        self.work, self.unit = args.work_dir, args.sector_size
        self.image = self.work / "source.img"

    def stage(self, name):
        self.report["stage"] = name

    def passed(self, name):
        self.report["passed"].append(name)

    def preflight(self):
        self.stage("prerequisites")
        require(os.uname().sysname == "Linux" and 0 < os.getuid() == os.geteuid(), "login-user-only", "BLOCKED")
        verify_user("self")
        require(self.work.is_absolute() and self.work.resolve(strict=True) == self.work
                and self.work.lstat().st_mode == stat.S_IFDIR | 0o700
                and self.work.stat().st_uid == os.getuid() and not any(self.work.iterdir()),
                "private-empty-directory-required", "BLOCKED")
        require(shutil.disk_usage(self.work).free >= SIZE * 2, "fixture-space", "BLOCKED")
        self.provider = trusted(self.args.provider)
        require(self.provider.name == "lurker-luks" and not self.provider.stat().st_mode & 0o6000,
                "unsafe-provider", "BLOCKED")
        self.tools = {}
        for name in ("cryptsetup", "sudo", "losetup", "dd", "fusermount3"):
            path = shutil.which(name, path=ENV["PATH"])
            require(path, "missing-" + name, "BLOCKED")
            self.tools[name] = trusted(path)
        self.crypt = self.tools["cryptsetup"]
        self.sudo = [self.tools["sudo"], "-n", "--"]
        require(os.access("/dev/fuse", os.R_OK | os.W_OK), "fuse-access", "BLOCKED")
        version = command(*self.sudo, self.crypt, "--version", status="BLOCKED")
        match = re.match(rb"cryptsetup ([0-9]+\.[0-9]+\.[0-9]+)", version)
        require(match is not None, "stock-version", "BLOCKED")
        require(command(self.provider, "--lurker-userspace-version", status="FAIL") == VERSION,
                "provider-version")
        self.report.update(uid=os.getuid(), kernel=os.uname().release, provider=VERSION.decode().strip(),
                           cryptsetup=match[1].decode(), architecture=os.uname().machine,
                           provider_sha256=hashlib.sha256(self.provider.read_bytes()).hexdigest())
        self.passed("prerequisites")

    def same_image(self):
        require(identity(self.image.lstat()) == identity(os.fstat(self.fd)) == identity(self.source),
                "source-identity")

    def unchanged(self):
        self.same_image()
        require(digest(self.fd, self.offset) == self.header_digest, "metadata-modified")

    def prepare(self, password, binary):
        self.stage("stock-format")
        method, cipher = self.args.method, self.args.cipher
        self.same_image()
        command(self.crypt, *format_args(method, cipher, self.unit), self.image, data=password,
                status="BLOCKED")
        self.stage("stock-second-slot")
        self.same_image()
        command(self.crypt, "luksAddKey", "--batch-mode", "--key-file", "-", "--keyfile-size",
                str(len(password)), "--new-keyfile", "-", "--new-keyfile-size", str(len(binary)),
                *kdf(method, cipher), self.image, data=password + binary, status="BLOCKED")
        self.stage("stock-metadata")
        self.same_image()
        before = digest(self.fd, SIZE)
        options = ["--dump-json-metadata"] if method == "luks2" else []
        raw = command(self.crypt, "luksDump", *options, self.image)
        self.offset, self.copy_bytes, costs = metadata(raw, method, cipher, self.unit)
        self.size = SIZE - self.offset
        self.identifier = uuid.UUID(command(self.crypt, "luksUUID", self.image).decode("ascii").strip()).hex
        require(digest(self.fd, SIZE) == before, "metadata-inspection-modified-source")
        self.header_digest = digest(self.fd, self.offset)
        self.report.update(payload_offset=self.offset, payload_bytes=self.size, key_bits=512,
                           header_copies=2 if self.copy_bytes else 1, slot_costs=costs)
        self.passed("stock-profile-and-two-bound-slots")

    def mapping(self, mapper):
        self.same_image()
        name = mapper.name
        target = os.readlink(mapper)
        require(re.fullmatch(r"(?:\.\./|/dev/)dm-[0-9]{1,7}", target), "unexpected-mapper-node")
        device = Path(target).name
        node = (Path("/dev") / device).lstat()
        root = Path("/sys/devices/virtual/block") / device
        require(stat.S_ISBLK(node.st_mode) and node.st_uid == 0 and not node.st_mode & 0o002
                and (root / "dev").read_text().strip() == f"{os.major(node.st_rdev)}:{os.minor(node.st_rdev)}"
                and (root / "dm/name").read_text().strip() == name
                and (root / "dm/uuid").read_text().strip() == f"CRYPT-{self.args.method.upper()}-{self.identifier}-{name}"
                and int((root / "size").read_text()) * 512 == self.size
                and (root / "ro").read_text().strip() == "0", "mapper-identity")
        slaves = list((root / "slaves").iterdir())
        require(len(slaves) == 1 and re.fullmatch(r"loop[0-9]{1,7}", slaves[0].name), "mapper-backing")
        loop = slaves[0].name
        raw = command(*self.sudo, self.tools["losetup"], "--list", "--json", "--output",
                      "NAME,AUTOCLEAR,RO,BACK-INO,BACK-MAJ:MIN,OFFSET,SIZELIMIT", "/dev/" + loop)
        rows = json.loads(raw)["loopdevices"]
        require(len(rows) == 1 and loop_matches(rows[0], self.source, loop), "loop-identity")
        return (node.st_rdev, node.st_ino, loop)

    def reference(self, key, slot, samples, write):
        self.stage("stock-write" if write else "stock-read")
        self.unchanged()
        mapper = Path("/dev/mapper") / ("lurkerqa_" + secrets.token_hex(16))
        require(not present(mapper), "occupied-reference-mapper", "ERROR")
        # Only this held regular fixture can be passed to stock cryptsetup.
        pinned = f"/proc/{os.getpid()}/fd/{self.fd}"
        command(*self.sudo, self.crypt, "open", "--type", self.args.method, "--batch-mode",
                "--key-file", "-", "--key-slot", str(slot), pinned, mapper.name, data=key,
                status="BLOCKED" if write else "ERROR")
        original = self.mapping(mapper)
        try:
            for offset, sample in samples.items():
                require(self.mapping(mapper) == original, "reference-changed")
                args = [*self.sudo, self.tools["dd"], f"bs={self.unit}", "count=3", "status=none"]
                if write:
                    command(*args, f"of={mapper}", f"seek={offset // self.unit}", "iflag=fullblock",
                            "conv=nocreat,notrunc,fsync", data=sample)
                else:
                    result = command(*args, f"if={mapper}", f"skip={offset // self.unit}")
                    require(result == sample, "provider-to-kernel")
        finally:
            require(self.mapping(mapper) == original, "reference-close-identity")
            command(*self.sudo, self.crypt, "close", mapper.name)
            backing = Path("/sys/devices/virtual/block") / original[2] / "loop/backing_file"
            deadline = time.monotonic() + 10
            while present(mapper) or present(backing):
                require(time.monotonic() < deadline, "reference-not-released")
                time.sleep(0.05)
        self.unchanged()

    @contextmanager
    def serve(self, key, *, access="rw", refuse=False, stale=False, copy=None, method=None):
        """Do not stat a FUSE inode until the foreground process signals readiness."""
        self.unchanged()
        path = copy or self.image
        source = path.lstat()
        require(source.st_mode == stat.S_IFREG | 0o600 and source.st_uid == os.getuid()
                and source.st_nlink == 1, "non-private-fixture")
        parent = mount_parent(self.work, Path("/run/user") / str(os.getuid()))
        session = parent / ("lurker-sector-" + secrets.token_hex(16))
        raw = session / "raw"
        ready, stopped = session / "crypto-ready", session / "crypto-stopped"
        mounted = session / "crypto-mount"
        session.mkdir(mode=0o700)
        raw.mkdir(mode=0o700)
        underlay = identity(raw.lstat())
        require(mount_id(raw, access) is None, "occupied-fuse-path")
        args = [self.provider, "--serve", method or self.args.method, path, str(source.st_dev),
                str(source.st_ino + int(stale)), raw, access]
        child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, env=ENV)
        seen = None
        try:
            try:
                with child.stdin:
                    child.stdin.write(key)
            except BrokenPipeError:
                require(refuse and stale, "provider-input-failed")
            deadline = time.monotonic() + 120
            while child.poll() is None and not present(ready):
                if seen is None:
                    seen = mount_id(raw, access)
                require(time.monotonic() < deadline, "provider-start-timeout")
                time.sleep(0.05)
            current = mount_id(raw, access)
            require(seen is None or current == seen, "mount-identity-changed")
            seen = current
            if seen is not None:
                marker(mounted, seen[0] + b"\n")
            else:
                require(stale and not present(mounted), "unbound-mount-receipt")
            if refuse:
                require(child.poll() == 1 and not present(ready), "expected-refusal")
                yield None
            else:
                require(child.poll() is None and seen is not None, "provider-start-failed")
                verify_user(child.pid)
                marker(ready, b"ready\n")
                require(not present(stopped), "premature-close-acknowledgment")
                try:
                    fcntl.flock(self.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    fcntl.flock(self.fd, fcntl.LOCK_UN)
                    raise Check("missing-exclusive-source-lock")
                volume = raw / "volume"
                fd = os.open(volume, os.O_NOFOLLOW | (os.O_RDWR if access == "rw" else os.O_RDONLY))
                try:
                    view = os.fstat(fd)
                    require(view.st_mode == stat.S_IFREG | (0o600 if access == "rw" else 0o400)
                            and view.st_uid == os.getuid() and view.st_size == self.size
                            and f"{os.major(view.st_dev)}:{os.minor(view.st_dev)}".encode() == seen[1],
                            "provider-geometry-or-permissions")
                    if access == "ro":
                        denied(lambda: os.close(os.open(volume, os.O_RDWR | os.O_NOFOLLOW)), "writable-reader")
                    yield fd
                    verify_user(child.pid)
                    self.report["worker"] = {"uid": os.getuid(), "capabilities": 0, "seccomp": "filter",
                                             "no_new_privs": True, "exclusive_lock": True}
                except OSError as error:
                    raise Check("provider-io") from error
                finally:
                    os.close(fd)
        finally:
            with child.stdout:
                if seen is not None:
                    require(mount_id(raw, access) == seen, "unsafe-unmount")
                    command(self.tools["fusermount3"], "-u", raw, status="FAIL")
                code = child.wait(timeout=30)
                output = child.stdout.read(256)
            require(mount_id(raw, access) is None and identity(raw.lstat()) == underlay, "mount-not-released")
        check_exit(code, output, refuse, stale)
        if refuse:
            require(not any(present(p) for p in (stopped, ready)), "false-clean-close")
        else:
            marker(stopped, b"clean\n")
        self.unchanged()
        require(identity(path.lstat()) == identity(source), "fixture-identity-changed")
        raw.rmdir()
        for notice in (mounted, ready, stopped):
            notice.unlink(missing_ok=True)
            pending = session / ("." + notice.name + ".tmp")
            if refuse and present(pending):
                marker(pending, b"")
                pending.unlink()
        session.rmdir()

    def reject(self, reason, key, *, stale=False, damage=None, method=None):
        self.stage(reason)
        path = self.image
        if damage is not None:
            # The damaged copy has its own inode. Never mutate the interchange fixture.
            path = self.work / "damaged.img"
            with path.open("xb", buffering=0) as out:
                header = bytearray(os.pread(self.fd, self.offset, 0))
                require(len(header) == self.offset, "short-metadata-copy")
                if damage >= 0:
                    header[damage] ^= 1
                require(out.write(header) == self.offset, "short-metadata-write")
                out.truncate(SIZE - (1 if damage < 0 else 0))
                os.fsync(out.fileno())
        with path.open("rb") as stream:
            length = os.fstat(stream.fileno()).st_size
            before = digest(stream.fileno(), length)
            with self.serve(key, refuse=True, stale=stale, copy=path, method=method):
                pass
            require(before == digest(stream.fileno(), length), "refusal-modified-fixture")
        if damage is not None:
            path.unlink()
        self.report["refused"].append(reason)

    def exercise(self):
        self.preflight()
        self.report["cleanup"] = "retained"
        password = b" " + secrets.token_hex(24).encode() + b" "
        binary = os.urandom(32) + b"\0\n\xff" + os.urandom(32)
        with self.image.open("xb+", buffering=0) as stream:
            self.fd = stream.fileno()
            os.posix_fallocate(self.fd, 0, SIZE)
            self.source = os.fstat(self.fd)
            self.prepare(password, binary)
            self.reject("stale-inode", password, stale=True)
            other = "luks2" if self.args.method == "luks1" else "luks1"
            self.reject("wrong-version", password, method=other)
            self.reject("partial-final-unit", password, damage=-1)
            self.reject("damaged-primary", password, damage=0)
            if self.copy_bytes:
                self.reject("damaged-secondary", password, damage=self.copy_bytes)
            self.reject("wrong-password", password.strip())
            self.reject("wrong-binary-after-nul", binary[:-1] + bytes([binary[-1] ^ 1]))
            for slot, (label, key) in enumerate((("password", password), ("binary", binary))):
                samples = windows(self.size, self.unit)
                self.reference(key, slot, samples, write=True)
                self.stage("provider-" + label)
                with self.serve(key) as fd:
                    verify_reads(fd, samples, self.unit, self.size)
                    self.passed("stock-to-provider-" + label)
                    denied(lambda: os.pwrite(fd, b"!", self.size), "past-end-write")
                    denied(lambda: os.ftruncate(fd, self.size + self.unit), "volume-growth")
                    rewrite(fd, samples, self.unit)
                    verify_reads(fd, samples, self.unit, self.size)
                self.reference(key, slot, samples, write=False)
                self.passed("provider-to-stock-" + label)
            self.stage("read-only-reopen")
            before = digest(self.fd, SIZE)
            with self.serve(password, access="ro") as fd:
                verify_reads(fd, samples, self.unit, self.size)
            require(before == digest(self.fd, SIZE), "reader-modified-fixture")
            self.passed("read-only-reopen")
            self.passed("all-header-bytes-unchanged")
            self.stage("cleanup")
            self.unchanged()
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.image.unlink()
        require(not any(self.work.iterdir()), "unexpected-residual")
        self.report["cleanup"] = "clean"
        self.passed("verified-release")


def denied(operation, reason):
    try:
        operation()
    except OSError as error:
        require(error.errno in {errno.EPERM, errno.EACCES, errno.EROFS, errno.ENOSPC,
                                errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL}, reason)
    else:
        raise Check(reason)


def evaluate(args):
    report = {"schema": 1, "method": args.method, "cipher": args.cipher, "sector_bytes": args.sector_size,
              "reference": "stock-cryptsetup-dm-crypt", "requested_mode": "unprivileged",
              "stage": "profile", "filesystem": None,
              "status": "ERROR", "cleanup": "not-needed", "passed": [], "refused": []}
    try:
        format_args(args.method, args.cipher, args.sector_size)
        Probe(args, report).exercise()
        report.update(status="PASS", stage="complete")
    except Check as error:
        report.update(status=error.status, reason=error.reason)
    except (OSError, ValueError, LookupError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        # Exceptions can contain commands, output, metadata or private pathnames.
        report.update(reason=type(error).__name__)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable", action="store_true", required=True)
    parser.add_argument("--provider", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--method", choices=("luks1", "luks2"), required=True)
    parser.add_argument("--cipher", choices=("aes", "serpent", "twofish"), required=True)
    parser.add_argument("--sector-size", type=int, choices=(512, 4096), required=True)
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    report = evaluate(args)
    print(json.dumps(report, sort_keys=True))
    return EXIT[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
