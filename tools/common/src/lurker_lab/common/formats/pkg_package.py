"""Inspect a native FreeBSD or DragonFly PKG without extracting its payload."""

import argparse
import hashlib
import io
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.records import load_json
from .elf_libraries import elf_library_names
from lurker_lab.common.validation import digest, evidence_path, fields
from lurker_lab.common.formats.unix_stage import resolve_link


PREFIX = "usr/local/"
PRODUCTS = {PREFIX + "bin/" + name for name in ("lurker", "lurker-helper", "lurker-desktop")}
CONTROL = {"+MANIFEST", "+COMPACT_MANIFEST"}
MANIFEST_FIELDS = {"name", "origin", "version", "comment", "maintainer", "www", "abi", "arch", "prefix", "flatsize",
                   "licenses", "licenselogic", "desc", "categories", "annotations", "deps",
                   "shlibs_required", "shlibs_provided"}


def runtime_setup(files, prefix):
    record = files.get(prefix + "share/lurker/lurker_runtime")
    if record is None:
        return False
    if record != {"sha256": "1eda5bc3b6bb41d1504687e962b5f6df9abe927e6cdb5a15974187ee5b1480f0", "executable": False}:
        raise ValueError("unapproved BSD runtime setup")
    return True


def native_checksums(stream):
    sha, blake = hashlib.sha256(), hashlib.blake2b()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        sha.update(block)
        blake.update(block)
    # PKG type 2 uses historical little-endian base32, not RFC 4648.
    # Format reference: https://github.com/freebsd/pkg/blob/master/libpkg/pkg_checksum.c
    raw, alphabet = blake.digest(), "ybndrfg8ejkmcpqxot1uwisza345h769"
    bits = int.from_bytes(raw, "little")
    encoded = "".join(alphabet[(bits >> shift) & 31] for shift in range(0, len(raw) * 8, 5))
    return sha.hexdigest(), {"1$" + sha.hexdigest(), "2$" + encoded}


def validate_files(files):
    if not isinstance(files, dict) or not files or not PRODUCTS | {PREFIX + "share/lurker/manifest.json"} <= files.keys():
        raise ValueError("native PKG expectation omits required product files")
    desktop = {PREFIX + name for name in DESKTOP_PATHS}
    if not desktop <= files.keys():
        raise ValueError("BSD package lacks the desktop launcher or icons")
    for name, record in files.items():
        evidence_path(name)
        if name not in PRODUCTS and name not in desktop and not name.startswith((PREFIX + "libexec/lurker/", PREFIX + "share/lurker/")):
            raise ValueError("native PKG expectation contains an unrelated system path")
        if not isinstance(record, dict):
            raise ValueError("native PKG file expectation must be a record")
        if name in desktop and record.get("executable") is not False:
            raise ValueError("BSD desktop assets must be regular non-executable files")
        if set(record) == {"symlink"}:
            if not isinstance(record["symlink"], str) or not record["symlink"]:
                raise ValueError("native PKG symlink expectation is invalid")
        else:
            fields(record, "sha256 executable")
            digest(record["sha256"])
            if type(record["executable"]) is not bool:
                raise ValueError("native PKG executable expectation must be a boolean")
    if any(files[name].get("executable") is not True for name in PRODUCTS):
        raise ValueError("native PKG products must be executable regular files")


def validate_dependencies(dependencies):
    if not isinstance(dependencies, dict):
        raise ValueError("native PKG dependencies must be a map")
    for name, record in dependencies.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_+.-]+", name):
            raise ValueError("invalid native PKG dependency name")
        fields(record, "origin version")
        if (not isinstance(record["origin"], str) or not re.fullmatch(r"[A-Za-z0-9_+.-]+/[A-Za-z0-9_+.-]+", record["origin"])
                or not isinstance(record["version"], str) or not re.fullmatch(r"[A-Za-z0-9_+.,:-]+", record["version"])):
            raise ValueError("invalid native PKG dependency identity")


def inspect_pkg(package, expected_sha256, files, version, abi, altabi, system, osreldate, dependencies):
    package = Path(package)
    info = package.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or sha256_file(package) != digest(expected_sha256):
        raise ValueError("native PKG candidate is not a single verified regular file")
    validate_files(files)
    validate_dependencies(dependencies)
    if (system not in {"FreeBSD", "DragonFly"} or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
            or not isinstance(abi, str) or not abi.lower().startswith(system.lower() + ":")
            or not isinstance(altabi, str) or not altabi.lower().startswith(system.lower() + ":")
            or not re.fullmatch(r"[0-9]+", osreldate)):
        raise ValueError("invalid native PKG platform expectation")
    controls, members, observed, checksums, total = {}, {}, {}, {}, 0
    needed, provided = set(), set()
    # The product wrapper selects txz explicitly. No untrusted executable is run.
    with tarfile.open(package, "r:xz") as archive:
        for member in archive:
            if (member.mode & 0o7000 or member.sparse is not None or member.size < 0
                    or set(member.pax_headers) - {"path", "linkpath"}
                    or member.pax_headers.get("path", member.name) != member.name
                    or member.pax_headers.get("linkpath", member.linkname) != member.linkname):
                raise ValueError("native PKG member has unsafe metadata")
            if member.name in CONTROL:
                if (member.name in controls or not member.isfile() or member.mode != 0o644 or member.uid != 0 or member.gid != 0
                        or member.uname != "root" or member.gname != "wheel" or member.size > 16 * 1024**2):
                    raise ValueError("native PKG control must be one bounded root-owned JSON file")
                controls[member.name] = load_json(archive.extractfile(member).read())
                continue
            if not member.name.startswith("/"):
                raise ValueError("native PKG payload must use its absolute install prefix")
            name = evidence_path(member.name[1:])
            if name in members or name not in files or not (member.isfile() or member.issym()):
                raise ValueError("native PKG has duplicate, unexpected or special payload")
            if member.uname != "root" or member.gname != "wheel":
                raise ValueError("native PKG payload owner is not root/wheel")
            total += member.size
            if total > 8 * 1024**3 or len(members) >= 250000:
                raise ValueError("native PKG payload exceeds the inventory limit")
            members[name] = member
            if member.issym():
                if member.mode not in {0o700, 0o755, 0o777} or member.size != 0:
                    raise ValueError("native PKG symlink has an invalid mode or size")
                observed[name] = {"symlink": member.linkname}
                _, checksums[name] = native_checksums(io.BytesIO(member.linkname.encode("utf-8")))
            else:
                executable = bool(member.mode & 0o111)
                if member.mode != (0o755 if executable else 0o644):
                    raise ValueError("native PKG payload has a nonstandard file mode")
                with archive.extractfile(member) as stream:
                    is_elf = stream.read(4) == b'\x7fELF'
                    stream.seek(0)
                    if is_elf:
                        if member.size > 512 * 1024**2:
                            raise ValueError('native PKG ELF input exceeds its bounded size')
                        data = stream.read(member.size + 1)
                        if len(data) != member.size:
                            raise ValueError('native PKG ELF payload is incomplete')
                        libraries = elf_library_names(data)
                        needed.update(libraries['needed'])
                        if libraries['soname'] is not None:
                            provided.add(libraries['soname'])
                        actual, checksums[name] = native_checksums(io.BytesIO(data))
                    else:
                        actual, checksums[name] = native_checksums(stream)
                    observed[name] = {"sha256": actual, "executable": executable}
    if set(controls) != CONTROL or observed != files:
        raise ValueError("native PKG payload differs from the verified staged files")
    for name, member in members.items():
        if any(str(parent) in members for parent in PurePosixPath(name).parents):
            raise ValueError("native PKG payload has a nondirectory ancestor")
        if member.issym():
            resolve_link(name, members)
    compact, full = controls["+COMPACT_MANIFEST"], controls["+MANIFEST"]
    if runtime_setup(files, PREFIX):
        expected_scripts = {"post-install": "/bin/sh /usr/local/share/lurker/lurker_runtime install",
                            "pre-deinstall": "/bin/sh /usr/local/share/lurker/lurker_runtime remove"}
        if full.pop("scripts", None) != expected_scripts:
            raise ValueError("unexpected runtime setup directives")
    if not isinstance(compact, dict) or not isinstance(full, dict) or set(compact) - MANIFEST_FIELDS or set(full) - MANIFEST_FIELDS - {"files"}:
        raise ValueError("native PKG contains unapproved control fields or executable scripts")
    if {name: value for name, value in full.items() if name != "files"} != compact:
        raise ValueError("native PKG compact and full manifests disagree")
    for name, expected_names in (('shlibs_required', needed - provided), ('shlibs_provided', provided)):
        names = full.get(name, [])
        if (not isinstance(names, list) or any(not isinstance(value, str) for value in names)
                or len(names) != len(set(names)) or set(names) != expected_names):
            raise ValueError('native PKG shared-library metadata differs from its verified ELF payload')
    expected = {"name": "lurker", "origin": "security/lurker", "version": version, "prefix": "/usr/local", "abi": abi, "arch": altabi,
                "licenses": ["GPLv3"], "categories": ["security"], "annotations": {system + "_version": osreldate}}
    if any(full.get(name) != value for name, value in expected.items()) or full.get("deps", {}) != dependencies:
        raise ValueError("native PKG identity or dependencies differ from the planned candidate")
    listed = full.get("files")
    if not isinstance(listed, dict) or set(listed) != {"/" + name for name in files}:
        raise ValueError("native PKG manifest does not declare the exact verified payload")
    for path, record in listed.items():
        if not isinstance(record, dict) or set(record) - {"sum", "uname", "gname", "perm", "mtime", "symlink_target"}:
            raise ValueError("native PKG file metadata has unapproved fields")
        member = members[path[1:]]
        if (record.get("uname") != "root" or record.get("gname") != "wheel" or record.get("perm") != format(member.mode, "04o")
                or not isinstance(record.get("sum"), str) or record["sum"] not in checksums[path[1:]]
                or (member.issym() and record.get("symlink_target") != member.linkname)
                or (not member.issym() and "symlink_target" in record)):
            raise ValueError("native PKG file metadata disagrees with its payload")
    if sha256_file(package) != expected_sha256:
        raise ValueError("native PKG candidate changed during inspection")
    return {"schema": 1, "valid": True, "package": "lurker", "version": version, "abi": abi,
            "sha256": expected_sha256, "bytes": info.st_size, "dependencies": dependencies, "files": observed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error("inspection output must be a new file")
    try:
        if args.request.stat().st_size > 16 * 1024**2:
            raise ValueError("native PKG inspection request exceeds its size limit")
        request = load_json(args.request.read_bytes())
        fields(request, "package sha256 files version abi altabi system osreldate dependencies")
        result = inspect_pkg(request["package"], request["sha256"], request["files"], request["version"], request["abi"],
                             request["altabi"], request["system"], request["osreldate"], request["dependencies"])
        code = 0
    except (OSError, ValueError, TypeError, KeyError, tarfile.TarError) as error:
        result, code = {"schema": 1, "valid": False, "error": str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
