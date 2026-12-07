"""Read a DEB through native dpkg-deb before any package installation."""

import argparse
from email.parser import Parser
import hashlib
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.records import atomic_json, sha256_file
from .bundles import load_json
from .schema import digest, evidence_path, fields
from .unix_stage import resolve_link


DPKG_DEB = "/usr/bin/dpkg-deb"
CONTROL_FIELDS = {"package", "version", "architecture", "section", "priority", "maintainer", "depends", "description", "installed-size"}
PUBLIC = {"usr/bin/lurker", "usr/bin/lurker-desktop", "usr/share/applications/io.lurker.desktop.desktop", "usr/share/pixmaps/lurker.png"}
DIRECTORIES = {"usr", "usr/bin", "usr/lib", "usr/lib/lurker", "usr/share", "usr/share/applications", "usr/share/pixmaps"}
DEPENDENCIES = {"libc6", "cryptsetup-bin", "btrfs-progs", "util-linux", "mount", "fuse3", "libfuse2t64", "libfuse3-4",
                "libgcc-s1", "libgomp1", "libstdc++6", "fontconfig", "fonts-dejavu-core", "libx11-6", "libxcursor1",
                "libx11-xcb1", "libxi6", "libxcb1", "libxkbcommon0", "libxkbcommon-x11-0", "libwayland-client0"}
_retained = []


class PackageProbeTimeout(RuntimeError):
    def __init__(self, activity):
        super().__init__("native package inspection exceeded its deadline")
        self.activity = activity


def archive_name(value):
    if value in (".", "./"):
        return ""
    return evidence_path(value[2:] if value.startswith("./") else value)


def native_tar(package, option, scratch):
    output, errors = scratch / (option + ".tar"), scratch / (option + ".stderr")
    argv = [DPKG_DEB, "--" + option, str(package)]
    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC"}
    with output.open("xb") as stdout, errors.open("xb") as stderr:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                   env=environment, start_new_session=True, close_fds=True)
        activity = {"pid": process.pid, "signature": process_identity(process.pid), "argv": argv, "retained": False}
        atomic_json(scratch / (option + ".process.json"), activity)
        try:
            code = process.wait(timeout=600)
        except subprocess.TimeoutExpired:
            activity["retained"] = True
            atomic_json(scratch / (option + ".process.json"), activity)
            _retained.append(process)
            raise PackageProbeTimeout(activity)
    if code != 0:
        raise ValueError("native package inspection failed: " + errors.read_bytes()[:16384].decode("utf-8", errors="replace"))
    if output.stat().st_size > 8 * 1024**3:
        raise ValueError("native package payload exceeds the size limit")
    return output


def tar_inventory(path, control=False):
    members, inventory, contents, total = {}, {}, {}, 0
    with tarfile.open(path, "r:") as archive:
        for member in archive:
            name = archive_name(member.name)
            if member.uid != 0 or member.gid != 0 or member.mode & 0o7000 or any("xattr" in key or "sparse" in key for key in member.pax_headers):
                raise ValueError("package member has unsafe ownership, mode or extended attributes")
            if not name:
                if not member.isdir() or member.mode & 0o777 != 0o755:
                    raise ValueError("package root is not a directory")
                continue
            if name in members or not (member.isdir() or member.isfile() or member.issym()):
                raise ValueError("duplicate or special package member")
            total += member.size
            if total > 8 * 1024**3 or len(members) >= 250000:
                raise ValueError("package member inventory exceeds its size limit")
            members[name] = member
            if member.isdir():
                if not control and name not in DIRECTORIES and not name.startswith("usr/lib/lurker/"):
                    raise ValueError("package contains an unrelated system directory")
                if member.mode & 0o777 != 0o755:
                    raise ValueError("package directory is not mode 0755")
            elif member.issym():
                inventory[name] = {"symlink": member.linkname}
            else:
                executable = bool(member.mode & 0o111)
                if member.mode & 0o777 != (0o755 if executable else 0o644):
                    raise ValueError("package file has a nonstandard payload mode")
                with archive.extractfile(member) as stream:
                    if control:
                        if member.size > 1024**2:
                            raise ValueError("package control member exceeds its size limit")
                        contents[name] = stream.read()
                        actual = hashlib.sha256(contents[name]).hexdigest()
                    else:
                        actual = hashlib.file_digest(stream, "sha256").hexdigest()
                inventory[name] = {"sha256": actual, "executable": executable}
    for name in members:
        if any(str(parent) in members and not members[str(parent)].isdir() for parent in PurePosixPath(name).parents):
            raise ValueError("package member has a nondirectory ancestor")
        if members[name].issym():
            resolve_link(name, members)
    return inventory, contents


def inspect_deb(package, expected_sha256, expected_files, version, architecture, scratch, glibc_floor=None):
    package, scratch = Path(package), Path(scratch)
    info = package.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or sha256_file(package) != digest(expected_sha256):
        raise ValueError("candidate package is not a single verified regular file")
    if not isinstance(expected_files, dict) or not expected_files:
        raise ValueError("candidate expectation requires a nonempty file inventory")
    for name, record in expected_files.items():
        evidence_path(name)
        if not isinstance(record, dict):
            raise ValueError("candidate file expectation must be a record")
        if set(record) == {"symlink"}:
            if not isinstance(record["symlink"], str) or not record["symlink"] or "\x00" in record["symlink"]:
                raise ValueError("candidate symlink expectation is invalid")
        else:
            fields(record, "sha256 executable")
            digest(record["sha256"])
            if type(record["executable"]) is not bool:
                raise ValueError("candidate executable expectation must be a boolean")
    if any(not (name.startswith("usr/lib/lurker/") or name in PUBLIC) for name in expected_files):
        raise ValueError("candidate expectation includes an unrelated system path")
    required = PUBLIC | {"usr/lib/lurker/bin/" + name for name in ("lurker", "lurker-helper", "lurker-desktop")} | {"usr/lib/lurker/share/lurker/manifest.json"}
    if not required.issubset(expected_files):
        raise ValueError("candidate expectation omits required product or integration files")
    for name in ("lurker", "lurker-desktop"):
        if expected_files["usr/bin/" + name] != {"symlink": "../lib/lurker/bin/" + name}:
            raise ValueError("candidate public launcher expectation differs from the fixed layout")
    for name in ("lurker", "lurker-helper", "lurker-desktop"):
        if expected_files["usr/lib/lurker/bin/" + name].get("executable") is not True:
            raise ValueError("candidate product expectation requires an executable regular file")
    scratch.mkdir(mode=0o700)
    controls, contents = tar_inventory(native_tar(package, "ctrl-tarfile", scratch), control=True)
    if set(controls) != {"control"} or controls["control"].get("executable") is not False:
        raise ValueError("candidate package contains maintainer scripts or other executable control inputs")
    header = Parser().parsestr(contents["control"].decode("utf-8", errors="strict"))
    if header.defects or header.get_payload().strip():
        raise ValueError("native package control is not one valid control paragraph")
    names = [name.lower() for name in header.keys()]
    if len(names) != len(set(names)) or set(names) - CONTROL_FIELDS:
        raise ValueError("duplicate or unapproved native package control field")
    control_fields = {name.lower(): value for name, value in header.items()}
    if control_fields.get("package") != "lurker" or control_fields.get("version") != version or control_fields.get("architecture") != architecture:
        raise ValueError("native package identity differs from the planned candidate")
    clauses = [set(re.findall(r"(?:^|\|)\s*([a-z0-9][a-z0-9+.-]*)", value)) for value in control_fields.get("depends", "").split(",")]
    if any({name} not in clauses for name in DEPENDENCIES) or not any(clause and clause.issubset({"sudo", "pkexec"}) for clause in clauses):
        raise ValueError("native package omits a required runtime dependency")
    if glibc_floor is not None and not re.search(r"(?:^|,)\s*libc6\s*\(>=\s*" + re.escape(glibc_floor) + r"\)", control_fields["depends"]):
        raise ValueError("native package libc floor differs from the compiled dependency requirements")
    files, _ = tar_inventory(native_tar(package, "fsys-tarfile", scratch))
    if files != expected_files:
        raise ValueError("native package payload differs from the verified staged files and integration assets")
    return {"schema": 1, "valid": True, "package": "lurker", "version": version, "architecture": architecture,
            "sha256": expected_sha256, "bytes": info.st_size, "control_sha256": controls["control"]["sha256"],
            "dependencies": control_fields.get("depends", ""), "files": files}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error("inspection output must be a new file")
    try:
        if args.request.stat().st_size > 2 * 1024**2:
            raise ValueError("package inspection request exceeds its size limit")
        request = load_json(args.request.read_bytes())
        fields(request, "package sha256 files version architecture scratch glibc_floor")
        result = inspect_deb(request["package"], request["sha256"], request["files"], request["version"],
                             request["architecture"], request["scratch"], request["glibc_floor"])
        code = 0
    except PackageProbeTimeout as error:
        result = {"schema": 1, "valid": False, "timed_out": True, "retained": error.activity}
        code = 124
    except (OSError, ValueError, TypeError, KeyError, tarfile.TarError) as error:
        result = {"schema": 1, "valid": False, "error": str(error)}
        code = 1
    atomic_json(args.output, result)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
