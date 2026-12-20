"""Read-only admission of an independently supplied Debian or Ubuntu release."""

from email.parser import Parser
import hashlib
from pathlib import PurePosixPath
import re
import stat
import subprocess
import tarfile

from lurker_lab.suites.bundles import load_json
from lurker_lab.common.formats.deb_package import CONTROL_FIELDS, DEPENDENCIES, archive_name, native_tar
from lurker_lab.common.formats.linux_payload import validate_files
from .desktop_assets import desktop_digests
from .portable_deb_elf import LOADER, check_libraries, elf_info
from lurker_lab.suites.schema import digest, fields, schema, sequence, text
from lurker_lab.common.formats.unix_stage import HOST_FUSE, MANIFEST, PRODUCTS, resolve_bundled_dependency


def check_container(path):
    """Require exactly the three native members, including their ar padding."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 8 * 1024**3:
        raise ValueError("DEB must be a single bounded regular file")
    with path.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise ValueError("invalid DEB ar signature")
        for expected in ("debian-binary", "control.tar", "data.tar"):
            header = stream.read(60)
            size = header[48:58].strip()
            if len(header) != 60 or header[-2:] != b"`\n" or not size.isdigit() or not int(size):
                raise ValueError("invalid DEB member header for " + expected)
            name = header[:16].rstrip().removesuffix(b"/").decode("ascii")
            if expected == "debian-binary":
                if name != expected or int(size) != 4 or stream.read(4) != b"2.0\n":
                    raise ValueError("invalid DEB format version")
            else:
                if name not in {expected + suffix for suffix in ("", ".gz", ".xz", ".zst")}:
                    raise ValueError("unexpected DEB member in place of " + expected)
                stream.seek(int(size), 1)
                if int(size) % 2 and stream.read(1) != b"\n":
                    raise ValueError("invalid DEB member padding")
        if stream.tell() != info.st_size:
            raise ValueError("truncated or trailing DEB member")


def members(archive):
    """Validate native tar boundaries and common rules before reading any content."""
    result = {}
    for member in archive:
        name = archive_name(member.name)
        if (name in result or (name and not name.isprintable()) or len(result) >= 250000
                or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE)
                or member.pax_headers or member.sparse is not None or not name and not member.isdir()):
            raise ValueError(f"unexpected or duplicate DEB member {name!r}")
        modes = {0o755} if member.isdir() else {0o777} if member.issym() else {0o644, 0o755}
        if (member.uid or member.gid or member.uname not in ("", "root") or member.gname not in ("", "root")
                or member.mode not in modes or member.size < 0 or not member.isfile() and member.size):
            raise ValueError(f"unsafe DEB ownership, mode or size for {name!r}")
        result[name] = member
    archive.fileobj.seek(archive.offset)
    padding = archive.fileobj.read(1024 * 1024 + 1)
    if not 1024 <= len(padding) <= 1024 * 1024 or len(padding) % 512 or any(padding):
        raise ValueError("invalid or trailing DEB tar end records")
    result.pop("", None)
    return result


def control(path):
    if path.stat().st_size > 2 * 1024**2:
        raise ValueError("DEB control archive exceeds size limit")
    with tarfile.open(path, "r:") as archive:
        entries = members(archive)
        if "postinst" in entries:
            from lurker_lab.common.formats.deb_package import POSTINST
            script = entries.pop("postinst")
            if (not script.isfile() or script.mode != 0o755 or script.size != len(POSTINST)
                    or archive.extractfile(script).read() != POSTINST):
                raise ValueError("unexpected DEB maintainer scripts")
        if set(entries) != {"control"}:
            raise ValueError("DEB contains maintainer scripts or unexpected controls")
        item = entries["control"]
        if not item.isfile() or item.mode != 0o644 or item.size > 1024**2:
            raise ValueError("invalid DEB control file")
        raw = archive.extractfile(item).read().decode("utf-8")
    header = Parser().parsestr(raw)
    values = {name.lower(): value for name, value in header.items()}
    if (header.defects or header.get_payload().strip() or "\x00" in raw or "\r" in raw
            or len(header) != len(values) or not values.keys() <= CONTROL_FIELDS
            or not values.get("description") or not values.get("maintainer")):
        raise ValueError("invalid, duplicate or unexpected DEB control field")
    version = values.get("version", "")
    if (values.get("package") != "lurker" or values.get("architecture") != "amd64"
            or not re.fullmatch(r"[0-9][0-9A-Za-z.+~\-]*", version)):
        raise ValueError("invalid DEB package identity, version or architecture")
    clauses = [part.strip() for part in values.get("depends", "").split(",")]
    floors = [m[1] for part in clauses if (m := re.fullmatch(r"libc6\s*\(>=\s*([0-9]+(?:\.[0-9]+)+)\)", part))]
    auth = [part for part in clauses if re.fullmatch(r"sudo\s*\|\s*pkexec|pkexec\s*\|\s*sudo", part)]
    if (len(floors) != 1 or len(auth) != 1 or len(clauses) != len(DEPENDENCIES) + 1
            or not DEPENDENCIES - {"libc6"} <= set(clauses)):
        raise ValueError("DEB runtime dependencies differ from the approved set")
    return version, floors[0]


def check_runtime(floor):
    """Query the current native registrations without running package code."""
    options = dict(stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                   env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    fmt = "${Package}\t${Architecture}\t${db:Status-Abbrev}\t${Version}\n"
    query = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=" + fmt,
                            *sorted(DEPENDENCIES | {"sudo", "pkexec"})], **options)
    # One of the two authorization alternatives may be absent (exit 1).
    if query.returncode not in (0, 1):
        raise ValueError("DEB dependency query failed: " + query.stderr[:1024])
    installed = {}
    for row in query.stdout.splitlines():
        name, arch, status, version = row.split("\t")
        if arch in {"amd64", "all"} and status in {"ii ", "hi "} and version:
            installed[name] = version
    missing = DEPENDENCIES - installed.keys()
    if not installed.keys() & {"sudo", "pkexec"}:
        missing.add("sudo | pkexec")
    if missing:
        raise ValueError("missing installed DEB dependencies: " + ", ".join(sorted(missing)))
    result = subprocess.run(["/usr/bin/dpkg", "--compare-versions", installed["libc6"], "ge", floor], **options)
    if result.returncode:
        raise ValueError(f"DEB needs libc6 >= {floor}, observed {installed['libc6']}")


PREFIX = "usr/lib/lurker/"
BACKENDS = "libexec/lurker/backends/"
JAVA = BACKENDS + "cryptomator/"
LICENSES = "share/lurker/licenses/"
PROVENANCE = "share/lurker/provenance/"
VERA = "veracrypt-userspace/"
ENGINES = {"cryfs", "gocryptfs", "lurker-veracrypt", "lurker-veracrypt-create"}
EXECUTABLES = ({"bin/" + name for name in PRODUCTS} | {BACKENDS + name for name in ENGINES}
               | {JAVA + name for name in ("lurker-cryptomator", "runtime/bin/java")})
# Reviewed integration files live outside the embedded inventory.
ASSETS = desktop_digests("usr/")


def inventory(archive, entries):
    files, binaries = {}, {}
    for name, member in entries.items():
        if member.isdir():
            continue
        leaf = PurePosixPath(name).name
        if HOST_FUSE.fullmatch(leaf) or leaf in {"lurker-fs", "lklfuse"}:
            raise ValueError("DEB bundles a host filesystem prerequisite")
        if member.issym():
            files[name] = {"symlink": member.linkname}
            continue
        executable = member.mode == 0o755
        relative = name.removeprefix(PREFIX)
        with archive.extractfile(member) as stream:
            magic = stream.read(4)
            stream.seek(0)
            if magic == b"\x7fELF":
                if member.size > 512 * 1024**2:
                    raise ValueError("DEB ELF file exceeds its size limit")
                data = stream.read()
                binaries[relative] = elf_info(data)
                actual = hashlib.sha256(data).hexdigest()
            else:
                if executable and (relative != JAVA + "lurker-cryptomator" or not magic.startswith(b"#!")):
                    raise ValueError("unexpected non-ELF executable: " + name)
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
        files[name] = {"sha256": actual, "executable": executable}
    validate_files(files)
    for name, expected in ASSETS.items():
        if files[name] != {"sha256": expected, "executable": False}:
            raise ValueError("DEB integration asset differs: " + name)
    parents = {str(p) for name in files for p in PurePosixPath(name).parents if p.parts}
    if parents & files.keys() or entries.keys() - files.keys() - parents:
        raise ValueError("DEB has a nondirectory ancestor or unrelated directory")
    return files, binaries


def verify_dependencies(manifest, binaries, private, dirs, floor):
    required, checked, versions = {}, set(), []
    for binary in manifest["native_dependencies"]:
        fields(binary, "file bundled dependencies")
        name = text(binary["file"])
        if type(binary["bundled"]) is not bool or not isinstance(binary["dependencies"], list):
            raise ValueError("invalid DEB dependency inventory")
        if not binary["bundled"]:
            continue  # Verify host libraries by current SONAME and ABI below.
        name = resolve_bundled_dependency(name, private, dirs)
        if name not in binaries or name in checked:
            raise ValueError("unexpected or duplicate DEB binary: " + name)
        checked.add(name)
        soname, needed, _ = binaries[name]
        if soname and (HOST_FUSE.fullmatch(soname) or soname in {"libc.so.6", PurePosixPath(LOADER).name}):
            raise ValueError("bundled host runtime library: " + soname)
        declared = {}
        for dependency in binary["dependencies"]:
            library = text(dependency["name"])
            abi = set(sequence(dependency["required_versions"], text, unique=True))
            if library in declared or needed.get(library) != abi:
                raise ValueError("DEB dependency differs from ELF: " + library)
            declared[library] = abi
            checksum = digest(dependency["sha256"])
            if dependency["bundled"] is True:
                target = resolve_bundled_dependency(dependency["path"], private, dirs)
                if (manifest["files"][target]["sha256"] != checksum or target not in binaries
                        or binaries[target][0] != library or not abi <= binaries[target][2]):
                    raise ValueError("invalid private DEB dependency: " + library)
            elif dependency["bundled"] is False:
                source = PurePosixPath(text(dependency["path"]))
                if ".." in source.parts or not any(source.is_relative_to(root) for root in
                                                   ("/usr/lib", "/usr/lib64", "/lib", "/lib64")):
                    raise ValueError("invalid DEB system library path: " + library)
                required.setdefault(library, set()).update(abi)
            else:
                raise ValueError("invalid DEB dependency origin")
            versions.extend(tuple(map(int, v[6:].split("."))) for v in abi
                            if re.fullmatch(r"GLIBC_[0-9]+(?:\.[0-9]+)+", v))
        if declared != needed:
            raise ValueError("missing ELF dependencies for " + name)
    if checked != binaries.keys():
        raise ValueError("DEB native dependency inventory omits a binary")
    if not versions or ".".join(map(str, max(versions))) != floor:
        raise ValueError("DEB libc floor differs from its ELF requirements")
    return required


def verify_provenance(read, files, private, dirs):
    manifest = read(MANIFEST)
    rust = read(PROVENANCE + "rust-binaries.json")
    notices = read(LICENSES + "rust/packages.json")
    crypto = read(JAVA + "manifest.json")
    vera = read(PROVENANCE + VERA + "artifact-manifest.json")
    for record in (manifest, rust, vera, crypto):
        schema(record["schema"])
        if record["os"] != "Linux" or record["architecture"] != "x86_64":
            raise ValueError("DEB provenance platform mismatch")
    commits = {digest(r["source_commit"], git=True) for r in (manifest, rust, notices, vera)
               if r.get("source_commit") is not None}
    if len(commits) > 1:
        raise ValueError("conflicting embedded DEB source revisions")
    selected = {"luks", "luks1", "veracrypt", "cryfs", "cryptomator", "gocryptfs"}
    artifacts = {"cryfs", "cryptomator", "gocryptfs", "veracrypt-userspace"}
    filesystem = {"bundled": False, "helper": "lurker-fs", "protocol": 5,
                  "contract": "private-crypto-external-filesystem"}
    if (set(sequence(manifest["selected_backends"], text, unique=True)) != selected
            or set(sequence(manifest["bundled_artifacts"], text, unique=True)) != artifacts
            or manifest["userspace_filesystem"] != filesystem or manifest["userspace_filesystem"]["bundled"] is not False
            or not manifest["desktop_runtime"]["system_fonts"] or manifest["self_contained"] is not False):
        raise ValueError("DEB lacks the full Linux release profile")
    if (rust["backend"] != "binaries" or sorted(notices["products"]) != sorted(PRODUCTS)
            or not notices["packages"] or rust["files"] != {p: {"sha256": files["bin/" + p]["sha256"]} for p in PRODUCTS}):
        raise ValueError("DEB products or Rust notices differ from build provenance")
    expected = set(EXECUTABLES) | {PROVENANCE + "rust-binaries.json", LICENSES + "LURKER-LICENSE"}
    expected.update(LICENSES + "fonts/" + f for f in ("InterTight-OFL.txt", "JetBrainsMono-OFL.txt", "README.md"))
    for name, record in rust["rust_notices"]["files"].items():
        key = LICENSES + "rust/" + name
        if record != files[key]:
            raise ValueError("DEB Rust license inventory differs: " + key)
        expected.add(key)
    for name in ("cryfs", "gocryptfs"):
        key = PROVENANCE + name + ".json"
        record = read(key)
        if (record["backend"] != name or record["sha256"] != files[BACKENDS + name]["sha256"]
                or not record["license_files"]):
            raise ValueError("invalid DEB engine provenance: " + name)
        expected.add(key)
        for leaf, checksum in record["license_files"].items():
            key = LICENSES + name + "/" + leaf
            if files[key]["sha256"] != digest(checksum):
                raise ValueError("DEB engine notice differs: " + key)
            expected.add(key)
    if crypto["backend"] != "cryptomator" or crypto["mount"]["runtime"] != "libfuse3":
        raise ValueError("invalid DEB Cryptomator runtime")
    expected.add(JAVA + "manifest.json")
    for name, checksum in crypto["files"].items():
        key = JAVA + name
        resolved = resolve_bundled_dependency(key, private, dirs)
        if not resolved.startswith(JAVA) or files[resolved]["sha256"] != digest(checksum):
            raise ValueError("DEB Cryptomator runtime differs: " + key)
        expected.add(key)
    vera_files = {"creator-source.json", "userspace-crypto-source.json", "private-libraries.json",
                  "lurker-veracrypt", "lurker-veracrypt-create", "licenses/VeraCrypt.txt"}
    if vera["backend"] != "veracrypt-userspace" or not vera_files <= vera["files"].keys():
        raise ValueError("invalid DEB VeraCrypt provenance")
    expected.add(PROVENANCE + VERA + "artifact-manifest.json")
    for name, record in vera["files"].items():
        if name.startswith("licenses/"):
            key = LICENSES + VERA + name.removeprefix("licenses/")
        elif name in {"private-libraries.json", "creator-source.json", "userspace-crypto-source.json"}:
            key = PROVENANCE + VERA + name
        elif name.startswith("lib/") or name in {"lurker-veracrypt", "lurker-veracrypt-create"}:
            key = BACKENDS + name
        else:
            raise ValueError("unexpected DEB VeraCrypt artifact: " + name)
        if files[key] != record:
            raise ValueError("DEB VeraCrypt artifact differs: " + key)
        expected.add(key)
    expected.add(BACKENDS + "private-libraries.json")
    if files[BACKENDS + "private-libraries.json"] != files[PROVENANCE + VERA + "private-libraries.json"]:
        raise ValueError("DEB private library inventory differs")
    libraries = read(BACKENDS + "private-libraries.json")
    for source, binary in (("creator-source.json", "lurker-veracrypt-create"),
                           ("userspace-crypto-source.json", "lurker-veracrypt")):
        origin = read(PROVENANCE + VERA + source)
        if (origin["binary_sha256"] != files[BACKENDS + binary]["sha256"]
                or libraries["helpers"][binary]["sha256"] != origin["binary_sha256"]
                or origin["private_libraries_sha256"] != files[BACKENDS + "private-libraries.json"]["sha256"]):
            raise ValueError("DEB VeraCrypt helper differs from provenance: " + binary)
    if files.keys() != expected:
        raise ValueError("DEB private file inventory differs: " + min(files.keys() ^ expected))
    return manifest, next(iter(commits), None)


def payload(path, floor):
    with tarfile.open(path, "r:") as archive:
        entries = members(archive)
        files, binaries = inventory(archive, entries)
        private = {k.removeprefix(PREFIX): v for k, v in entries.items() if k.startswith(PREFIX)}
        dirs = {str(p) for k in private for p in PurePosixPath(k).parents}
        records = {k: files[PREFIX + k] for k, v in private.items() if not v.isdir() and k != MANIFEST}
        for name, record in records.items():
            if "symlink" in record:
                if not name.startswith((JAVA, BACKENDS + "lib/")):
                    raise ValueError("unexpected DEB private link: " + name)
                resolve_bundled_dependency(name, private, dirs)
            if record.get("executable") and name not in EXECUTABLES and not name.startswith(JAVA + "runtime/"):
                raise ValueError("unexpected DEB executable: " + name)
        for name in sorted(EXECUTABLES):
            if records.get(name, {}).get("executable") is not True:
                raise ValueError("missing DEB executable: " + name)
        if JAVA + "runtime/lib/server/libjvm.so" not in binaries:
            raise ValueError("DEB lacks a native JVM")
        for name in ("runtime/lib/modules", "mods/lurker-cryptomator-1.0.0.jar", "licenses/CRYPTOMATOR-NOTICES.md"):
            if not records.get(JAVA + name, {}).get("sha256"):
                raise ValueError("missing DEB Cryptomator component: " + name)

        def read(name):
            item = private[name]
            if not item.isfile() or item.mode != 0o644 or item.size > 16 * 1024**2:
                raise ValueError("invalid DEB metadata: " + name)
            return load_json(archive.extractfile(item).read())

        manifest, commit = verify_provenance(read, records, private, dirs)
        # Reject integer substitutes for boolean mode flags before comparing dictionaries.
        validate_files(files | {PREFIX + k: v for k, v in manifest["files"].items()})
        if manifest["files"] != records:
            raise ValueError("DEB payload differs from embedded file inventory")
        required = verify_dependencies(manifest, binaries, private, dirs, floor)
        return files, commit, required


def inspect_package(path, identity, scratch, *, product_commit=None):
    """Derive installation inputs from verified DEB bytes and the current worker."""
    if (identity.system != "Linux" or identity.arch != "x86_64" or identity.host_id not in {"debian", "ubuntu"}
            or identity.distribution != identity.host_id):
        raise ValueError("DEB requires an assigned x86_64 Debian or Ubuntu worker")
    try:
        check_container(path)
        version, floor = control(native_tar(path.absolute(), "ctrl-tarfile", scratch))
        files, commit, required = payload(native_tar(path.absolute(), "fsys-tarfile", scratch), floor)
        if commit and product_commit is not None and commit != product_commit:
            raise ValueError("DEB source revision differs from producer declaration")
        check_runtime(floor)
        check_libraries(required)
    except (OSError, KeyError, TypeError, AttributeError, IndexError, RecursionError, tarfile.TarError,
            subprocess.SubprocessError) as error:
        raise ValueError(f"DEB inspection failed ({type(error).__name__}): {error}") from error
    return {"version": version, "files": files, "native": {"architecture": "amd64"}, "product_commit": commit}
