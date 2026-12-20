"""Ship the verified filesystem programs separately from the crypto backends."""

import hashlib
import json
from pathlib import Path
import shutil

from lurker_lab.common.dependencies import DIRECTORY
from lurker_lab.common.recipes import linux_filesystem
from lurker_lab.common.recipes.component_proof import observe_installation, trusted_path
from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.common.validation import evidence_path


HELPERS = "libexec/lurker/filesystems/"
LINUX_BINARY = HELPERS + "lurker-fs"
FREEBSD_BINARY = HELPERS + "lklfuse-host-guardian"
LINUX_PROGRAM = Path("/usr/local/libexec/lurker-fs")
LINUX_CONTRACT = {"bundled": True, "helper": "lurker-fs", "protocol": 5,
                  "contract": "private-crypto-external-filesystem"}


def copy_checked(src, dest, expected, *, executable=False):
    if src.is_symlink() or not src.is_file() or dest.exists() or dest.is_symlink():
        raise ValueError("invalid filesystem release member: " + str(src))
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    dest.chmod(0o755 if executable else 0o644)
    if sha256_file(dest) != expected:
        raise ValueError("filesystem release checksum mismatch: " + str(src))


def stage_linux(prefix, source, exported):
    trusted_path(LINUX_PROGRAM)
    installed = LINUX_PROGRAM.resolve(strict=True).parent
    role = linux_filesystem.ROLE
    record = read_json(installed / "host-filesystem-source.json")
    release = source.dependency(role)
    lkl, stable = release["lkl"], release["stable_patch"]
    if (record["role"] != role or record["protocol"] != 5 or record["source"] != [lkl["repository"], lkl["revision"]]
            or record["source_archive_sha256"] != lkl["sha256"] or record["stable_patch"] != stable):
        raise ValueError("installed lurker-fs differs from the selected release")
    share = prefix / "share/lurker"
    bundle = share / "sources" / role
    drivers = {"BTRFS", "EXT4", "XFS", "NTFS3", "EXFAT", "VFAT"}
    config = (exported / "build-config").read_text().splitlines()
    missing = sorted(driver for driver in drivers if f"CONFIG_{driver}_FS=y" not in config)
    if missing:
        raise ValueError("lurker-fs lacks required drivers: " + ", ".join(missing))
    files = record["files"]
    copy_checked(installed / "lurker-fs", prefix / LINUX_BINARY, files["lurker-fs"]["sha256"], executable=True)
    for name, proof in files.items():
        if name.startswith("licenses/"):
            copy_checked(installed / evidence_path(name), share / "licenses" / role / name[9:], proof["sha256"])
    copy_checked(installed / "verified-source-inputs.json", bundle / "verified-source-inputs.json",
                 files["verified-source-inputs.json"]["sha256"])
    sources = {name: hashlib.sha256(source.read(name)).hexdigest() for name in linux_filesystem.RECIPE}
    sources.update({"build-config": record["config_sha256"], f"sources/lkl-{lkl['revision']}.tar.gz": lkl["sha256"],
                    f"sources/patch-{stable['version']}.xz": stable["sha256"]})
    for name, checksum in sources.items():
        copy_checked(exported / evidence_path(name), bundle / name, checksum)
    # Keep the source proof while excluding compiler arguments and local cache paths.
    proof = {key: record[key] for key in ("role", "protocol", "host_fuse", "source_inputs", "files")}
    proof["sources"] = sources
    (share / "provenance/linux-filesystem.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")


def stage_freebsd(prefix, source):
    role = "freebsd-guardian"
    installed = observe_installation(role, "lklfuse")
    if not installed:
        raise ValueError("FreeBSD guardian and source proof are missing")
    root = Path(installed["manifest"]).parent
    record = read_json(root / "host-tool.json")
    release = source.dependency(role)
    builder = "tools/environment/scripts/build-freebsd-lkl.py"
    if (any(record.get(key) != value for key, value in release.items())
            or record["guardian_protocol"] != "freebsd-lkl-guardian-5" or installed["sha256"] != record["binary_sha256"]):
        raise ValueError("installed FreeBSD guardian differs from the selected release")
    sources = {"sources/linux.tar.gz": release["source_sha256"]}
    sources.update(("sources/" + name, value) for name, value in release["port_patches"])
    headers = source.constant(builder, "GUARDIAN_FILES")
    for path in (builder, f"{DIRECTORY}/{role}.json", "lurker/native/freebsd/lkl/host-io.patch",
                 "lurker/native/freebsd/lkl/guardian-io.patch", *("lurker/" + name for name in headers)):
        name = path.removeprefix("lurker/") if path.startswith("lurker/") else Path(path).name
        sources["sources/" + name] = hashlib.sha256(source.read(path)).hexdigest()
    if record["sources"] != sources:
        raise ValueError("FreeBSD guardian source inventory differs from the selected release")
    share = prefix / "share/lurker"
    copy_checked(Path(installed["path"]), prefix / FREEBSD_BINARY, installed["sha256"], executable=True)
    copy_checked(root / "COPYING", share / "licenses" / role / "COPYING", record["copying_sha256"])
    for name, checksum in sources.items():
        copy_checked(root / evidence_path(name), share / "sources" / role / name, checksum)
    proof = {key: record[key] for key in ("guardian_protocol", "binary_sha256", "copying_sha256", "sources",
                                          "source_revision", "port_revision", "host_fuse")}
    (share / "provenance/freebsd-guardian.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
