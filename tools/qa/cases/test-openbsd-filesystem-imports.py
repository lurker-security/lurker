#!/usr/bin/env python3
"""Check read-only ext4 imports on OpenBSD with VeraCrypt.

Run an administrator-owned copy beside test-filesystem-cli.py. All fixture
passwords stay in memory. Receipts contain command names and content hashes.
"""
import argparse
from contextlib import contextmanager
import errno
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import stat
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("payload", Path(__file__).with_name("test-filesystem-cli.py"))
payload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(payload)

EXPECTED_PAYLOAD = {
    "bitcoin.pdf": "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553",
    "page.txt": "3dd28fcbabe78fd1a6e5e0a2d5a71761328ad9680cd07eaddfce4167b07db861",
}
NATIVE_READER = "/sbin/mount_ext2fs"


def verify_seed(path, expected_sha256):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
        raise ValueError("Reader seed must be a nonempty regular file")
    observed_sha256 = payload.file_hash(path)
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or observed_sha256 != expected_sha256:
        raise ValueError("Reader seed differs from its frozen SHA-256")
    return {"bytes": info.st_size, "sha256": observed_sha256}


def reader_extent(label, image_bytes, seed_bytes):
    def read_number(name):
        values = re.findall(r"(?m)^" + re.escape(name) + r":[ \t]*([0-9]+)[ \t]*$", label)
        if len(values) != 1:
            raise ValueError("Native reader disklabel has an absent or ambiguous geometry field")
        return int(values[0])

    sector = read_number("bytes/sector")
    total = read_number("total sectors")
    rows = re.findall(r"(?m)^[ \t]*a:[ \t]*(.*)$", label)
    if sector != 512 or total * sector != image_bytes or len(rows) != 1:
        raise ValueError("Native reader disklabel and auxiliary image do not identify one common extent")
    partition = re.fullmatch(r"([0-9]+)[ \t]+([0-9]+)[ \t]+MSDOS(?:[ \t].*)?", rows[0])
    if partition is None:
        raise ValueError("Native reader disklabel lacks the expected partition type")
    length, offset = map(int, partition.groups())
    if offset != 64 or offset + length != total or not 0 < seed_bytes <= length * sector:
        raise ValueError("Raw seed does not fit the checked terminal native reader partition")
    return {"offset": offset * sector, "bytes": length * sector, "image_bytes": image_bytes}


def reader_mapping(listing, image):
    def field(label):
        values = [line.removeprefix(label) for line in listing.splitlines() if line.startswith(label)]
        if len(values) != 1:
            raise ValueError("The VeraCrypt listing must identify one reader fixture")
        return values[0]

    device = re.fullmatch(r"/dev/(vnd(?:0|[1-9][0-9]{0,4}))c", field("Virtual Device: "))
    auxiliary = field("Lurker Auxiliary Directory: ")
    if (field("Volume: ") != str(image) or device is None
            or not re.fullmatch(r"/tmp/\.veracrypt_aux_mnt-[a-f0-9]{32}", auxiliary)):
        raise ValueError("The VeraCrypt listing does not match the private reader fixture")
    return device[1], Path(auxiliary) / "volume"


def owned_auxiliary(observation, unit, path):
    parent = path.parent.lstat()
    if (parent.st_uid != 0 or not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o077
            or not os.path.ismount(path.parent)):
        raise ValueError("The VeraCrypt auxiliary path must be a private mount")
    info = path.lstat()
    description = re.escape(f"{unit}: covering {path} on ") + rf"\S+, inode {info.st_ino}"
    if (info.st_dev != parent.st_dev or info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
            or re.fullmatch(description, observation) is None):
        raise ValueError("Native vnode does not cover the case's private VeraCrypt auxiliary file")
    return {"device": info.st_dev, "inode": info.st_ino, "bytes": info.st_size}


@contextmanager
def native_reader(run, command, mountpoint):
    if os.path.ismount(mountpoint):
        raise RuntimeError("Native reader needs its newly created mountpoint")
    mounted = False
    try:
        run(command)
        mounted = True
        yield
    finally:
        if mounted or os.path.ismount(mountpoint):
            run(["/sbin/umount", mountpoint])
        if os.path.ismount(mountpoint):
            raise RuntimeError("Native reader mount remains after normal unmount")


def refused_write(mountpoint):
    target = mountpoint / "lurker-readonly-check"
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as error:
        if error.errno not in {errno.EROFS, errno.EACCES, errno.EPERM} or os.path.lexists(target):
            raise
        return errno.errorcode[error.errno]
    os.close(descriptor)
    raise RuntimeError("Read-only import accepted a new file")


def readonly_ext4(inventory, mountpoint):
    rows = re.findall(r"(?m)^(\S+) on " + re.escape(str(mountpoint))
                      + r" type (\S+) \(([^)]*)\)$", inventory)
    return (len(rows) == 1 and re.fullmatch(r"/dev/vnd[0-9]+a", rows[0][0]) is not None
            and rows[0][1] == "ext2fs" and "read-only" in rows[0][2].split(", "))


def refused_create(binary, directory):
    target = directory / "rejected-create.img"
    if os.path.lexists(target):
        raise RuntimeError("Import create rejection needs a fresh target path")
    log = directory / "cli-create-rejected.log"
    argv = [str(binary), "create", "--method", "veracrypt", "--filesystem", "ext4",
            "--color=never", str(target), "--size=512MiB"]
    status = payload.terminal(argv, None, 180, log)
    expected = "lurker: ext4 is unavailable in stable builds on openbsd."
    if (status != {"exit_code": 1, "prompts": 0, "timed_out": False}
            or expected not in log.read_text().splitlines() or os.path.lexists(target)):
        raise RuntimeError("The CLI must reject ext4 creation before a prompt or a new target")
    return {"exit": status["exit_code"], "prompts": status["prompts"], "diagnostic": expected, "target_absent": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--backend", required=True, type=Path)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--filesystem", choices=("ext4",), required=True)
    parser.add_argument("--raw-image", required=True, type=Path)
    parser.add_argument("--seed-sha256", required=True)
    parser.add_argument("--cycles", type=int, choices=[1, 2], default=2)
    parser.add_argument("--reader-only", action="store_true", help="run the seeded reader case without a create attempt")
    args = parser.parse_args()
    if platform.system() != "OpenBSD" or os.geteuid() != 0:
        parser.error("Run on an assigned OpenBSD host with administrator authorization")
    if not (Path(NATIVE_READER).is_file() and os.access(NATIVE_READER, os.X_OK)):
        print(json.dumps({"filesystem": args.filesystem, "status": "blocked", "missing_native_reader": NATIVE_READER}))
        return 2
    directory = Path(tempfile.mkdtemp(prefix="import-ext4-", dir=args.root))
    if len(os.fsencode(directory / "native")) >= 90:
        directory.rmdir()
        parser.error("The OpenBSD mount path must have less than 90 bytes")
    directory.chmod(0o700)
    raw_seed = directory / "seed.img"
    try:
        if not stat.S_ISREG(args.raw_image.lstat().st_mode):
            raise ValueError("Reader seed must be a regular file")
        shutil.copyfile(args.raw_image, raw_seed)
        raw_seed.chmod(0o600)
        seed = verify_seed(raw_seed, args.seed_sha256)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    mountpoint = directory / "mount"
    mountpoint.mkdir(mode=0o700)
    native_mount = directory / "native"
    native_mount.mkdir(mode=0o700)
    image = directory / "vault.img"
    password = secrets.token_urlsafe(30)
    result = {"filesystem": args.filesystem, "backend": "veracrypt", "mode": "readonly",
              "commit": args.commit, "binary_sha256": payload.file_hash(args.binary),
              "backend_sha256": payload.file_hash(args.backend), "fixture": str(directory),
              "commands": [], "status": "running", "seed": seed, "expected_sha256": EXPECTED_PAYLOAD}
    attached = False
    cli_mounted = False

    def run(command, input_data=None):
        command = list(map(str, command))
        completed = subprocess.run(command, input=input_data, capture_output=True, timeout=180)
        log = directory / f"{len(result['commands']):02d}-native.log"
        log.write_bytes(completed.stdout + completed.stderr)
        log.chmod(0o600)
        result["commands"].append({"argv": command, "exit_code": completed.returncode, "log": str(log)})
        if completed.returncode:
            raise RuntimeError("Native command failed: " + command[0])
        return completed.stdout.decode().strip()

    def hashes(target):
        if not os.path.ismount(target):
            raise RuntimeError("OS mount absent; refusing underlay reads")
        output = {}
        for name in EXPECTED_PAYLOAD:
            path = target / name
            if not path.is_file() or path.is_symlink():
                raise RuntimeError("Imported payload absent: " + name)
            output[name] = payload.file_hash(path)
        return output

    try:
        run([args.backend, "--text", "--non-interactive", "--create", "--force", "--volume-type=normal",
             "--encryption=AES", "--hash=SHA-512", "--filesystem=none", "--random-source=/dev/urandom",
             "--pim=0", "--keyfiles=", "--stdin", "--size=512M", image], (password + "\n").encode())
        run([args.backend, "--text", "--non-interactive", "--mount", "--filesystem=none",
             "--protect-hidden=no", "--pim=0", "--keyfiles=", "--stdin", image], (password + "\n").encode())
        attached = True
        listing = run([args.backend, "--text", "--non-interactive", "--list", "--verbose", image])
        name, auxiliary_image = reader_mapping(listing, image)
        mapped = "/dev/" + name + "a"

        def observe_auxiliary():
            return owned_auxiliary(run(["/sbin/vnconfig", "-l", name]), name, auxiliary_image)

        before = observe_auxiliary()
        # Native label outside the imported filesystem, preserving partition a
        # when VeraCrypt closes and reopens its encrypted vnode.
        run(["/bin/dd", "if=/dev/zero", "of=/dev/r" + name + "c", "bs=1m", "count=1"])
        for argv, settings in ((["/sbin/disklabel", "-wAT-", name], b"/ *\n"),
                               (["/sbin/disklabel", "-E", name], b"d a\na a\n64\n*\nMSDOS\nw\nq\n")):
            if observe_auxiliary() != before:
                raise RuntimeError("VeraCrypt auxiliary fixture changed before disklabel")
            run(argv, settings)
        extent = reader_extent(run(["/sbin/disklabel", name]), before["bytes"], seed["bytes"])
        if observe_auxiliary() != before:
            raise RuntimeError("VeraCrypt auxiliary fixture changed before the seed copy")
        run(["/bin/dd", "if=" + str(raw_seed), "of=" + mapped, "bs=1m"])
        if observe_auxiliary() != before:
            raise RuntimeError("VeraCrypt auxiliary fixture changed during the seed copy")
        result["reader_extent"] = extent
        result["reader_auxiliary_identity"] = before
        native_command = ["/sbin/mount", "-t", "ext2fs", "-o", "ro", mapped, native_mount]
        result["native_reader_source"] = "mapped block partition"
        with native_reader(run, native_command, native_mount):
            observed = hashes(native_mount)
            if observed != result["expected_sha256"]:
                raise RuntimeError("Native encrypted-fixture reader changed payload hashes")
            result["native_reader_sha256"] = observed
            result["native_reader"] = "passed"
        run([args.backend, "--text", "--non-interactive", "--dismount", image])
        attached = False
        for cycle in range(args.cycles):
            status = payload.terminal([str(args.binary), "mount", "--method", "veracrypt",
                                       "--color=never", str(image), str(mountpoint)], password, 180,
                                      directory / f"cli-mount-{cycle}.log")
            result[f"cli_mount_{cycle}"] = status
            if status["exit_code"] or status["timed_out"]:
                raise RuntimeError("Ordinary CLI import mount failed")
            cli_mounted = True
            result[f"readonly_observed_{cycle}"] = readonly_ext4(run(["/sbin/mount"]), mountpoint)
            if not result[f"readonly_observed_{cycle}"]:
                raise RuntimeError("Native reader did not enforce read-only filesystem access")
            result[f"write_refused_{cycle}"] = refused_write(mountpoint)
            actual = hashes(mountpoint)
            if actual != result["expected_sha256"]:
                raise RuntimeError("Imported PDF/text hashes changed")
            result[f"observed_sha256_{cycle}"] = actual
            status = payload.terminal([str(args.binary), "unmount", "--method", "veracrypt", "--color=never", str(mountpoint)],
                                      None, 180, directory / f"cli-unmount-{cycle}.log")
            result[f"cli_unmount_{cycle}"] = status
            if status["exit_code"] or status["timed_out"] or os.path.ismount(mountpoint):
                raise RuntimeError("Readonly CLI close failed")
            cli_mounted = False
        if not args.reader_only:
            result["create_refused"] = refused_create(args.binary, directory)
        result["status"] = "passed"
    except Exception as error:
        result["status"] = "failed"
        result["error"] = str(error)
    finally:
        if cli_mounted or os.path.ismount(mountpoint):
            try:
                result["cleanup"] = payload.terminal(
                    [str(args.binary), "unmount", "--method", "veracrypt", "--color=never", str(mountpoint)],
                    None, 180, directory / "cleanup.log",
                )
                if result["cleanup"]["exit_code"] != 0 or result["cleanup"]["timed_out"]:
                    result["status"] = "failed"
            except (OSError, RuntimeError) as error:
                result["cleanup_error"] = str(error)
                result["status"] = "failed"
        if attached and not os.path.ismount(native_mount):
            try:
                run([args.backend, "--text", "--non-interactive", "--dismount", image])
            except Exception as error:
                result["native_cleanup_error"] = str(error)
                result["status"] = "failed"
        result["mount_remaining"] = os.path.ismount(mountpoint) or os.path.ismount(native_mount)
        if result["mount_remaining"]:
            result["status"] = "failed"
        payload.atomic_json(directory / "result.json", result)
    print(json.dumps({"filesystem": args.filesystem, "status": result["status"], "receipt": str(directory / "result.json")}))
    return 0 if result["status"] == "passed" and not result["mount_remaining"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
