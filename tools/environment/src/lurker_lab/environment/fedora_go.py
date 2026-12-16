"""Match Fedora's relocated Go notices to the native compiler RPM."""

from pathlib import Path
import re

from lurker_lab.common.records import sha256_file
from .protected_install import trusted_path
from .rpm_packages import RPM, query


GOROOT = Path("/usr/lib/golang")
LICENSE_DIRECTORY = Path("/usr/share/licenses/golang")
RPM_RC = "/usr/lib/rpm/rpmrc"
RPM_MACROS = "/usr/lib/rpm/macros"
RPM_DATABASE = "/usr/lib/sysimage/rpm"
OWNER_FORMAT = "%{NAME}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t%{LICENSE}\\n"
FILE_FORMAT = "[%{FILENAMES}\\t%{FILEDIGESTS}\\n]"
LICENSE = "BSD-3-Clause AND LicenseRef-Fedora-Public-Domain"


def rpm(*arguments):
    result = query([RPM, "--rcfile", RPM_RC, "--macros", RPM_MACROS, "--dbpath", RPM_DATABASE, *arguments])
    if result.stderr or len(result.stdout) > 65536:
        raise ValueError("unexpected output from the native Go RPM query")
    return result.stdout.splitlines()


def owner(path):
    rows = rpm("-qf", "--qf", OWNER_FORMAT, str(path))
    fields = rows[0].split("\t") if len(rows) == 1 else []
    if len(fields) != 6:
        raise ValueError("Go toolchain file requires exactly one native RPM owner")
    return fields


def native_notices(executable, goroot):
    if Path(goroot) != GOROOT:
        raise ValueError("selected Go does not report the Fedora RPM GOROOT")
    selected, compiler = Path(executable), GOROOT / "bin/go"
    if not selected.is_absolute() or not selected.samefile(compiler):
        raise ValueError("selected Go does not resolve to the Fedora RPM compiler")
    for path in (selected, compiler, LICENSE_DIRECTORY, RPM, RPM_RC, RPM_MACROS, RPM_DATABASE):
        trusted_path(path)
    package = owner(compiler)
    name, version, release, arch, source, license_id = package
    if (name != "golang-bin" or arch != "x86_64" or license_id != LICENSE
            or not re.fullmatch(r"[0-9.]+", version) or not re.fullmatch(r"[A-Za-z0-9.]+", release)
            or source != f"golang-{version}-{release}.src.rpm"):
        raise ValueError("selected Go compiler is outside the Fedora RPM family")

    license_package = ["golang", *package[1:]]
    paths = rpm("-q", "--licensefiles", "golang")
    checksums = dict(line.split("\t", 1) for line in rpm("-q", "--qf", FILE_FORMAT, "golang"))
    files = {}
    for label in ("LICENSE", "PATENTS", "NOTICE", "COPYRIGHT"):
        path = LICENSE_DIRECTORY / label
        if label != "LICENSE" and not (path.exists() or path.is_symlink()):
            continue
        trusted_path(path)
        if (path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 1024**2
                or str(path) not in paths or owner(path) != license_package):
            raise ValueError("Go runtime notice is outside the matching Fedora RPM")
        checksum = sha256_file(path)
        if checksums.get(str(path)) != checksum:
            raise ValueError("Go runtime notice bytes differ from the matching Fedora RPM")
        files[label] = {"path": str(path), "sha256": checksum}
    return {"directory": str(LICENSE_DIRECTORY), "compiler": package, "package": license_package, "files": files}
