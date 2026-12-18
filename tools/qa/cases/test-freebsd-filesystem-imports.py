#!/usr/bin/env python3
"""FreeBSD RO import checks using independently formatted APFS/Btrfs images.

Run an administrator-owned copy beside test-filesystem-cli.py. Normal native
crypto close precedes the tested CLI reopen; credentials remain on stdin.
"""
import argparse
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("payload", Path(__file__).with_name("test-filesystem-cli.py"))
payload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(payload)

NATIVE_ENVIRONMENT = {"LC_ALL": "C", "HOME": "/root",
                      "PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin"}


def open_sealed_apfs(image, receipt):
    with receipt.open("rb") as stream:
        content = stream.read(32769)
    if len(content) > 32768:
        raise ValueError("The APFS fixture receipt exceeds its size limit")
    manifest = json.loads(content)
    if (manifest["schema"] != 1 or manifest["filesystem"] != "APFS" or manifest["encrypted"] is not False
            or manifest["detached"] is not True or manifest["native_layout"]["readonly"] is not True):
        raise ValueError("The receipt must identify a detached and read-only verified APFS fixture")
    expected = manifest["payload"]
    if set(expected) != {"bitcoin.pdf", "page.txt"} or any(
        type(entry["bytes"]) is not int or not 0 < entry["bytes"] <= 4 * 1024**2
        or not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"]) for entry in expected.values()
    ):
        raise ValueError("The receipt must identify both fixed payload files and their digests")
    exported = manifest["export"]
    source = os.fdopen(os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
    try:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("The APFS fixture must be a regular file")
        header = source.read(48)
        if len(header) != 48 or header[32:36] != b"NXSB":
            raise ValueError("The APFS fixture does not contain the raw container header")
        block_bytes, blocks = struct.unpack_from("<IQ", header, 36)
        if (block_bytes not in (4096, 8192, 16384, 32768, 65536) or blocks < 1
                or block_bytes != exported["block_bytes"] or blocks != exported["blocks"]
                or not info.st_size == exported["bytes"] == block_bytes * blocks < 512 * 1024**2):
            raise ValueError("The APFS extent must match the sealed fixture and fit the test container")
        source.seek(0)
        checksum = hashlib.file_digest(source, "sha256").hexdigest()
        if checksum != exported["sha256"]:
            raise ValueError("The APFS bytes do not match the fixture receipt")
        source.seek(0)
        return source, checksum, expected
    except BaseException:
        source.close()
        raise


def require_refused_write(target):
    probe = target / (".lurker-write-probe-" + secrets.token_hex(12))
    try:
        descriptor = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as error:
        if error.errno != errno.EROFS:
            raise
        return {"status": "refused", "errno": "EROFS"}
    os.close(descriptor)
    raise RuntimeError("The mounted filesystem allowed file creation")


def verified_apfs_target(native, listing, image, original_units, size):
    volumes = re.findall(r"^Volume: (.+)$", listing, re.M)
    devices = re.findall(r"^Virtual Device: (/dev/md(?:0|[1-9][0-9]{0,7}))$", listing, re.M)
    auxiliary = re.findall(r"^Lurker Auxiliary Directory: (/tmp/\.veracrypt_aux_mnt(?:[0-9]+|-[a-f0-9]{32}))$", listing, re.M)
    if volumes != [str(image)] or len(devices) != 1 or len(auxiliary) != 1:
        raise RuntimeError("The VeraCrypt listing does not identify exactly one owned test fixture")
    device = devices[0]
    unit = device.removeprefix("/dev/")
    if unit in original_units or not stat.S_ISCHR(Path(device).lstat().st_mode):
        raise RuntimeError("The APFS destination is not a new native MD character device")
    path = Path(auxiliary[0])
    directory, volume = path.lstat(), (path / "volume").lstat()
    if (not stat.S_ISDIR(directory.st_mode) or not stat.S_ISREG(volume.st_mode)
            or directory.st_uid != 0 or volume.st_uid != 0 or directory.st_mode & 0o077 or volume.st_mode & 0o077):
        raise RuntimeError(f"The VeraCrypt auxiliary mount lacks private root ownership "
                           f"(directory uid {directory.st_uid} mode {directory.st_mode:#o}, "
                           f"volume uid {volume.st_uid} mode {volume.st_mode:#o})")
    mounts = [line.split() for line in native(["/sbin/mount", "-p"]).splitlines() if line.strip()]
    if sum(len(row) >= 4 and row[1] == str(path) and row[2] in {"fuse", "fusefs"} for row in mounts) != 1:
        raise RuntimeError("The original VeraCrypt auxiliary FUSE mount is missing")
    geom = native(["/sbin/geom", "md", "list", unit])
    header = [line.strip() for line in geom.splitlines() if line.strip()][:3]
    identity = re.findall(r"^\s*ident: (MD-DEV[0-9]+-INO[0-9]+)$", geom, re.M)
    lengths = re.findall(r"^\s*length: ([1-9][0-9]*)$", geom, re.M)
    if (header != ["Geom name: " + unit, "Providers:", "1. Name: " + unit]
            or identity != [f"MD-DEV{volume.st_dev}-INO{volume.st_ino}"]
            or len(lengths) != 1 or int(lengths[0]) != volume.st_size or volume.st_size < size
            or re.findall(r"^\s*type: (.+)$", geom, re.M) != ["vnode"]
            or re.findall(r"^\s*access: (.+)$", geom, re.M) != ["read-write"]):
        raise RuntimeError("The destination kernel identity or extent differs from the original test fixture")
    return device


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--backends", default="geli,veracrypt")
    parser.add_argument("--filesystems", default="apfs,btrfs,xfs")
    parser.add_argument("--apfs-seed", type=Path)
    parser.add_argument("--apfs-receipt", type=Path)
    args = parser.parse_args()
    if bool(args.apfs_seed) != bool(args.apfs_receipt):
        parser.error("supply --apfs-seed and --apfs-receipt together")
    if args.apfs_seed and ("apfs" not in args.filesystems.split(',') or "veracrypt" not in args.backends.split(',')):
        parser.error("the sealed APFS seed requires the VeraCrypt APFS reader case")
    os.umask(0o077)
    args.root = args.root.resolve(strict=True)
    engine = args.binary.parent.parent / "libexec/lurker/backends/lurker-veracrypt-bsd"
    statuses = []
    for backend in args.backends.split(','):
        for fs, raw_name in (("apfs", "apfs-import.cdr"), ("btrfs", "btrfs.img"), ("xfs", "probe-xfs.img"), ("ntfs", "ntfs4k.img")):
            if fs not in args.filesystems.split(','):
                continue
            if backend == "geli" and fs in ("apfs", "btrfs", "xfs"):
                continue
            raw = args.root / raw_name
            directory = Path(tempfile.mkdtemp(prefix=f"import-{backend}-{fs}-", dir=args.root))
            directory.chmod(0o700)
            image, target = directory / "vault.img", directory / "mount"
            target.mkdir(mode=0o700)
            password = secrets.token_urlsafe(30)
            result = {"backend": backend, "filesystem": fs, "mode": "readonly", "commit": args.commit,
                      "binary_sha256": payload.file_hash(args.binary),
                      "fixture": str(directory), "status": "running", "commands": []}
            backing = mapped = None
            native_vc = cli_mounted = False
            sealed = expected = None

            def native(command, auth=False, source=None):
                completed = subprocess.run(list(map(str, command)), input=(password + "\n").encode() if auth else None,
                                           stdin=source, env=NATIVE_ENVIRONMENT, capture_output=True, timeout=180)
                log = directory / f"{len(result['commands']):02d}-native.log"
                log.write_bytes(completed.stdout + completed.stderr)
                result["commands"].append({"argv": list(map(str, command)), "exit_code": completed.returncode, "log": str(log)})
                if completed.returncode:
                    raise RuntimeError("Native command failed: " + str(command[0]))
                return completed.stdout.decode().strip()

            def cli(action, operands, auth=True):
                status = payload.terminal([str(args.binary), action, "--method", backend, "--color=never", *map(str, operands)],
                                          password if auth else None, 180, directory / f"cli-{action}.log")
                result["cli_" + action] = status
                if status["exit_code"] or status["timed_out"]:
                    raise RuntimeError("CLI " + action + " failed")

            try:
                if fs == "apfs" and args.apfs_seed:
                    sealed, result["raw_sha256"], expected = open_sealed_apfs(args.apfs_seed, args.apfs_receipt)
                    raw = args.apfs_seed
                    result["seed"] = {"sha256": result["raw_sha256"], "bytes": os.fstat(sealed.fileno()).st_size}
                    result["backend_sha256"] = payload.file_hash(engine)
                    initial_units = native(["/sbin/mdconfig", "-l"]).split()
                    initial_mounts = native(["/sbin/mount", "-p"])
                else:
                    result["raw_sha256"] = payload.file_hash(raw)
                cli("create", [image, "--size=512MiB"])
                if backend == "geli":
                    backing = "/dev/" + native(["/sbin/mdconfig", "-a", "-t", "vnode", "-f", image])
                    native(["/sbin/geli", "attach", "-j", "-", backing], auth=True)
                    mapped = backing + ".eli"
                else:
                    native([engine, "--text", "--mount", "--non-interactive", "--stdin", "--pim=0", "--filesystem=none",
                            "--protect-hidden=no", "--keyfiles", "", image], auth=True)
                    native_vc = True
                    listing = native([engine, "--text", "--list", "--verbose", image])
                    if sealed is not None:
                        mapped = verified_apfs_target(native, listing, image, initial_units, os.fstat(sealed.fileno()).st_size)
                        result["reader_provider"] = mapped
                    else:
                        mapped = next(line.split(":", 1)[1].strip() for line in listing.splitlines() if line.startswith("Virtual Device:"))
                copy = ["/bin/dd", "of=" + mapped, "bs=64k"]
                if sealed is None:
                    copy.append("if=" + str(raw))
                native(copy, source=sealed)
                if sealed is not None:
                    sealed.seek(0)
                    if hashlib.file_digest(sealed, "sha256").hexdigest() != result["raw_sha256"]:
                        raise RuntimeError("The sealed APFS input changed during the copy")
                if backend == "geli":
                    native(["/sbin/geli", "detach", backing]); mapped = None
                    native(["/sbin/mdconfig", "-d", "-u", backing.removeprefix("/dev/md")]); backing = None
                else:
                    native([engine, "--text", "--dismount", image]); native_vc = False; mapped = None
                cli("mount", [image, target])
                cli_mounted = True
                if not os.path.ismount(target):
                    raise RuntimeError("CLI read-only mount missing")
                if expected is not None:
                    observed = {}
                    for name, record in expected.items():
                        file = target / name
                        info = file.lstat()
                        if not stat.S_ISREG(info.st_mode) or info.st_size != record["bytes"]:
                            raise RuntimeError("Mounted APFS payload is missing or differs in size")
                        observed[name] = payload.file_hash(file)
                    result["payload_sha256"] = observed
                    if observed != {name: record["sha256"] for name, record in expected.items()}:
                        raise RuntimeError("Mounted APFS payload digest differs from the sealed receipt")
                else:
                    result["payload_sha256"] = {name: payload.file_hash(target / name) for name in ("paper.pdf", "page.txt")}
                    if result["payload_sha256"]["paper.pdf"] != hashlib.sha256(payload.sample_pdf()).hexdigest():
                        raise RuntimeError("Independent PDF hash mismatch")
                    expected_text = {"apfs": "9cd617210a58d52a62ceee8402a2f15d3f59ec53408a15f965e60ed8e852fef0",
                                     "btrfs": "9460fe7f6dd53641f831e29a6e66e800553a42d328e4831ec5466cc3cb01211c",
                                     "xfs": hashlib.sha256(b"Independent native XFS read-only import. UTF-8: caf\xc3\xa9.\n").hexdigest(),
                                     "ntfs": "4a54aaf657d7208872bc68c10213176425a8921ad5736ca40458f2f0e0a3879c"}
                    if result["payload_sha256"]["page.txt"] != expected_text[fs]:
                        raise RuntimeError("Independent UTF-8 text hash mismatch")
                result["readonly_observed"] = bool(os.statvfs(target).f_flag & os.ST_RDONLY)
                if not result["readonly_observed"]:
                    raise RuntimeError("Mount did not enforce read-only mode")
                result["write_probe"] = require_refused_write(target)
                cli("unmount", [target], auth=False); cli_mounted = False
                if sealed is not None:
                    result["resources_restored"] = (native(["/sbin/mdconfig", "-l"]).split() == initial_units
                                                    and native(["/sbin/mount", "-p"]) == initial_mounts)
                    if not result["resources_restored"]:
                        raise RuntimeError("The APFS reader did not restore the original native resources")
                result["status"] = "passed"
                result["closed_container_sha256"] = payload.file_hash(image)
                image.unlink()
                result["successful_container_removed"] = True
            except Exception as error:
                result.update(status="failed", error=str(error))
            finally:
                if sealed is not None:
                    sealed.close()
                if cli_mounted or os.path.ismount(target):
                    try: cli("unmount", [target], auth=False)
                    except Exception as error: result["cleanup_error"] = str(error)
                if native_vc:
                    native([engine, "--text", "--dismount", image])
                elif mapped:
                    native(["/sbin/geli", "detach", backing])
                if backing:
                    native(["/sbin/mdconfig", "-d", "-u", backing.removeprefix("/dev/md")])
                result["mount_remaining"] = os.path.ismount(target)
                payload.atomic_json(directory / "result.json", result)
            statuses.append(result["status"])
            print(json.dumps({"backend": backend, "filesystem": fs, "status": result["status"], "receipt": str(directory / "result.json")}), flush=True)
    return 0 if statuses and all(status == "passed" for status in statuses) else 1


if __name__ == "__main__":
    raise SystemExit(main())
