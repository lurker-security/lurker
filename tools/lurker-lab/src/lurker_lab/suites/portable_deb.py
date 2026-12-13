"""Read-only admission of an independently supplied Debian or Ubuntu release."""

from email.parser import Parser
import re
import stat
import subprocess
import tarfile

from .deb_package import CONTROL_FIELDS, DEPENDENCIES, archive_name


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
