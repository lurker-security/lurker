#!/usr/bin/env python3
"""Binary-keyfile CLI conformance for GELI, PEFS and DragonFly LUKS1.

Reuse the qualified native CLI/PTY workload suite. Only fresh private children
of /tmp are used. Full evidence is retained; no forced unmount, native detach,
repair, package installation or automatic recovery is performed by this script.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import sys
import uuid

SPEC = importlib.util.spec_from_file_location("keyfile_conformance", Path(__file__).with_name("test-veracrypt-keyfiles.py"))
KEYFILES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(KEYFILES)
BASE = KEYFILES.conformance
BACKENDS = {"FreeBSD": {"geli", "pefs"}, "DragonFly": {"luks1"}}


def private_binary(binary):
    for path in [binary, *binary.parents]:
        info = path.stat()
        sticky_tmp = path == Path("/tmp") and info.st_mode & stat.S_ISVTX
        if info.st_uid != 0 or (info.st_mode & 0o022 and not sticky_tmp):
            raise ValueError(f"Root tests require an administrator-controlled binary and ancestors: {path}")
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("--binary must name an executable artifact")


def owned_path(value, root):
    if isinstance(value, dict):
        return any(owned_path(item, root) for item in value.values())
    if isinstance(value, list):
        return any(owned_path(item, root) for item in value)
    return isinstance(value, str) and value.startswith("/") and Path(os.path.normpath(value)).is_relative_to(root)


def clear_overrides():
    names = {"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
             "SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"}
    for name in list(os.environ):
        if name.startswith("LURKER_") or name in names:
            os.environ.pop(name, None)


def dragonfly_luks1_profile(source, expected_cipher):
    header_bytes = 592
    sector_bytes = 512

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid, info.st_gid,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    descriptor = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_uid != os.geteuid() or before.st_nlink != 1 or before.st_size % sector_bytes):
            raise AssertionError("LUKS1 profile requires the fresh owned regular test image")
        packet = os.pread(descriptor, header_bytes, 0)
        if (len(packet) != header_bytes or identity(os.fstat(descriptor)) != identity(before)
                or identity(source.lstat()) != identity(before)):
            raise AssertionError("LUKS1 test image changed during metadata observation")
    finally:
        os.close(descriptor)
    if packet[:8] != b"LUKS\xba\xbe\x00\x01":
        raise AssertionError("The fresh image does not use LUKS1")

    cipher, mode, digest = (packet[offset:offset + 32].split(b"\0", 1)[0] for offset in (8, 40, 72))
    payload_sectors, key_bytes = struct.unpack_from(">II", packet, 104)
    payload_offset = payload_sectors * sector_bytes
    if (expected_cipher not in {"aes", "serpent", "twofish"} or cipher != expected_cipher.encode("ascii")
            or mode != b"xts-plain64" or digest != b"sha256" or key_bytes != 64
            or not 0 < payload_offset < before.st_size or payload_offset > 16 * 1024**2):
        raise AssertionError("LUKS1 cipher, PBKDF2 digest or payload geometry differs")

    try:
        identifier = packet[168:208].split(b"\0", 1)[0].decode("ascii")
        parsed_uuid = uuid.UUID(identifier)
    except ValueError as error:
        raise AssertionError("The LUKS1 image UUID is invalid") from error
    if str(parsed_uuid) != identifier or not parsed_uuid.int:
        raise AssertionError("The LUKS1 image UUID is invalid")
    active_slots = []
    for index in range(8):
        state, iterations = struct.unpack_from(">II", packet, 208 + 48 * index)
        if state == 0x00AC71F3 and 1 <= iterations <= 0x7FFFFFFF:
            active_slots.append(index)
        elif state != 0x0000DEAD:
            raise AssertionError("The LUKS1 image has an invalid keyslot state")
    if len(active_slots) != 1:
        raise AssertionError("The fresh LUKS1 image must have one active keyslot")
    return {"format": "luks1", "cipher": expected_cipher, "mode": "xts-plain64", "key_bits": 512,
            "kdf": "pbkdf2", "digest": "sha256", "uuid": identifier, "active_slots": active_slots,
            "payload_offset_bytes": payload_offset, "payload_bytes": before.st_size - payload_offset}


def dragonfly_mapper_inventory():
    result = subprocess.run(["/sbin/dmsetup", "ls"], stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                            env=os.environ | {"LC_ALL": "C"})
    absent = (b"/dev/mapper/control: open failed: No such file or directory\n"
              b"Failure to communicate with kernel device-mapper driver.\nCommand failed\n")
    if (result.returncode == 1 and result.stdout == b"stat failed\n" and result.stderr == absent
            and not Path("/dev/mapper/control").exists()):
        return ""
    if result.returncode == 0 and not result.stderr and 0 < len(result.stdout) <= 65536:
        if result.stdout == b"No devices found\n":
            return ""
        return result.stdout.decode("utf-8", "strict")
    raise AssertionError("Native DragonFly mapper inventory is unavailable")


def dragonfly_luks1_mount(source, target, record, mount_table):
    image = source.lstat()
    identifier = record.get("id", "")
    if not isinstance(identifier, str) or not re.fullmatch(r"[0-9]{1,24}-[0-9]{1,24}-[0-9]{1,24}", identifier):
        raise AssertionError("Native DragonFly LUKS1 session identity is invalid")
    mapper = "/dev/mapper/lurker_luks1_" + identifier.replace("-", "_")
    mounted = record.get("mounted") or {}
    if (not stat.S_ISREG(image.st_mode) or record.get("version") != 1
            or record.get("backend") != "luks1" or record.get("source") != str(source)
            or record.get("identity") != {"dev": image.st_dev, "ino": image.st_ino}
            or record.get("physical") is not None or record.get("readonly") is not False
            or record.get("mapped") != mapper or mounted.get("readonly") is not False
            or mounted.get("source") != mapper or mounted.get("target") != str(target)
            or mounted.get("filesystem") != "ufs"):
        raise AssertionError("Native DragonFly LUKS1 session does not identify the owned writable UFS mount")
    prefix = f"{mapper} on {target} (ufs"
    rows = [line for line in mount_table.splitlines() if line.startswith((prefix + ",", prefix + ")"))]
    if len(rows) != 1 or "read-only" in rows[0][len(prefix):]:
        raise AssertionError("Live native DragonFly mount differs from its owned LUKS1 session")
    return {"native_filesystem": "ufs", "mapper": mapper, "target": str(target), "readonly": False}


class BSDKeyfileSuite(KEYFILES.KeyfileSuite):
    def __init__(self, options):
        super().__init__(options)
        # Guarantee binary delimiters instead of relying on random occurrence.
        # These are only our freshly created private keyfiles, never user files.
        for path in [self.keyfile, self.wrong_keyfile]:
            descriptor = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(b"\0\xff\n\r" + os.urandom(252))
                stream.flush()
                os.fsync(stream.fileno())
        self.result.update(suite=f"{platform.system().lower()}-binary-keyfile-cli", harness_sha256=BASE.file_hash(Path(__file__)),
                           parent_harness_sha256=BASE.file_hash(Path(BASE.__file__)),
                           credential_harness_sha256=BASE.file_hash(Path(KEYFILES.__file__)),
                           keyfile_prefix="NUL/FF/LF/CR; 256 bytes", no_password_prompts=True,
                           limits="No VM shutdown, forced detach, repair, desktop or external dependency qualification")
        if options.backend == "luks1":
            self.result["detection_mode"] = "explicit-then-auto"
        self.baseline = None
        self.save()

    def args(self, action, *operands):
        argv = super().args(action, *operands)
        if (self.options.backend == "luks1" and action == "mount" and self.result["cases"]
                and self.result["cases"][-1]["name"] == "unlock"):
            argv[argv.index("--type") + 1] = "luks1"
        return argv

    @staticmethod
    def native(argv):
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        if result.returncode or len(result.stdout) > 65536 or len(result.stderr) > 65536:
            raise AssertionError("Native resource query failed or exceeded bounded output")
        return result.stdout.decode("utf-8", "strict")

    def records(self):
        directory = Path("/var/run/lurker-bsd")
        if not directory.exists():
            return {}
        records = {}
        for path in directory.glob("*.json"):
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
                raise AssertionError("Unknown ownership journal; preserve it for inspection")
            value = json.loads(path.read_text())
            if owned_path(value, self.root):
                records[path.name] = value
        return records

    def footprint(self):
        footprint = {"mounts": self.native(["/sbin/mount", "-p"]), "sessions": self.records()}
        if self.options.backend == "luks1":
            footprint.update(vnodes=self.native(["/usr/sbin/vnconfig", "-l"]),
                             mappings=dragonfly_mapper_inventory())
        else:
            footprint.update(md=self.native(["/sbin/mdconfig", "-l"]),
                             geli=self.native(["/sbin/geli", "status"]))
        return footprint

    def cli(self, args, expected=True, password=None):
        before = self.footprint() if not expected else None
        result = super().cli(args, expected=expected, password=password)
        if before is not None and self.footprint() != before:
            raise AssertionError("Rejected CLI operation changed native resources or its journal; fixture retained")
        return result

    def create(self):
        self.baseline = self.footprint()
        super().create()
        expected_mode = 0o700 if self.options.backend == "pefs" else 0o600
        self.private_owned(self.source, expected_mode)
        if self.options.backend == "pefs":
            self.private_owned(self.source / ".pefs.db", 0o600)
        if self.footprint() != self.baseline:
            raise AssertionError("Create left native resources or an incomplete ownership journal")
        self.result["published_permissions"] = {"uid": os.geteuid(), "gid": os.getegid(),
                                                "mode": oct(expected_mode)}
        if self.options.backend == "luks1":
            self.result["native_luks1_profile"] = dragonfly_luks1_profile(self.source, self.options.cipher)
        self.save()

    @staticmethod
    def private_owned(path, mode):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (os.geteuid(), os.getegid(), mode):
            raise AssertionError("Lurker did not publish private storage owned by its invoking account")

    def mount(self, password=None, target=None, expected=True):
        super().mount(password=password, target=target, expected=expected)
        if expected:
            records = list(self.records().values())
            if len(records) != 1:
                raise AssertionError("Successful mount lacks exactly one recoverable owned session")
            if self.options.backend == "luks1":
                self.result["cases"][-1]["native_mount"] = dragonfly_luks1_mount(
                    self.source, target or self.mountpoint, records[0], self.native(["/sbin/mount"]))

    def incorrect(self):
        before = BASE.snapshot(self.source)
        super().incorrect()
        if BASE.snapshot(self.source) != before:
            raise AssertionError("Incorrect binary key changed encrypted bytes or source identity")

    def close(self):
        super().close()
        if self.footprint() != self.baseline:
            raise AssertionError("Close leaked a native resource or retained a completed ownership journal")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--backend", choices=["geli", "luks1", "pefs"], required=True)
    parser.add_argument("--cipher", choices=["aes", "serpent", "twofish"],
                        help="LUKS1 create cipher (default AES)")
    parser.add_argument("--commit", required=True, help="Verified exact full source Git SHA of the supplied CLI")
    parser.add_argument("--root", type=Path, default=Path("/tmp"))
    parser.add_argument("--payload", type=Path, help="Directory containing the fixed mounted payload files")
    parser.add_argument("--size-gb", default="0.125")
    parser.add_argument("--timeout", type=float, default=180)
    parser.set_defaults(mount_root=None, native_folder_authorization=False)
    options = parser.parse_args(argv)
    if options.backend not in BACKENDS.get(platform.system(), set()) or os.geteuid() != 0:
        parser.error("Run as root on the designated FreeBSD or DragonFly test guest with a native backend")
    if options.cipher is not None and options.backend != "luks1":
        parser.error("--cipher is only applicable to DragonFly LUKS1")
    if not re.fullmatch(r"[0-9a-f]{40}", options.commit) or not 0 < options.timeout <= 1800:
        parser.error("Use a full lowercase source SHA and a positive bounded timeout")
    from decimal import Decimal, InvalidOperation
    try:
        size = Decimal(options.size_gb)
        if not size.is_finite() or not Decimal("0.0625") <= size <= Decimal("1"):
            raise InvalidOperation
    except InvalidOperation:
        parser.error("Disposable file images must be between 0.0625 and 1 GiB")
    options.root = options.root.resolve(strict=True)
    if not options.root.is_dir() or not options.root.is_relative_to(Path("/tmp").resolve()):
        parser.error("--root must name an existing directory beneath /tmp")
    if options.payload is not None:
        options.payload = options.payload.resolve()
        if not options.payload.is_dir():
            parser.error("--payload must name an existing directory")
    options.binary = options.binary.resolve(strict=True)
    private_binary(options.binary)
    if options.backend in {"geli", "luks1"} and options.cipher is None:
        options.cipher = "aes"
    options.auto_detect = True
    options.unprivileged = False
    return options


def main(argv=None):
    try:
        options = parse_args(argv)
        clear_overrides()
        suite = BSDKeyfileSuite(options)
        result = suite.run()
        print(json.dumps({"schema": 1, "suite": result["suite"], "status": result["status"],
                          "backend": result["backend"], "authentication": result["authentication"],
                          "source_commit": result["source_commit"], "counts": result["counts"],
                          "duration_seconds": result["duration_seconds"], "result": str(suite.root / "result.json"),
                          "diagnostic": result.get("diagnostic")}))
        return 0 if result["status"] == "passed" else 1
    except (OSError, ValueError) as error:
        print(json.dumps({"schema": 1, "status": "blocked", "diagnostic": str(error)}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
