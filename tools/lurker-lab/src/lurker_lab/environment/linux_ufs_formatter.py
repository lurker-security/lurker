"""Provide the native FreeBSD makefs port for Linux UFS cases."""

from http.client import HTTPException
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

from lurker_lab.common.downloads import extract_sdk, fetch_pinned
from lurker_lab.common.records import atomic_json, sha256_file
from .probes import capability
from .protected_install import install, observe_installation, trusted_path
from .sdk_steps import command


ROLE = "linux-ufs-formatter"
BINARY = "makefs-freebsd"
REVISION = "607449619ef5f85b6a2b282e16182e342fdebeaa"
SOURCE = {
    "url": "https://codeload.github.com/kusumi/makefs/tar.gz/" + REVISION,
    "bytes": 685848,
    "sha256": "4e043a71825599d678166412873e4f853d3ff5777b991a4a686db271dcb44cc1",
    "version": REVISION,
}
BUILD_OPTIONS = ("USE_HAMMER2=0", "USE_EXFAT=0")
SYSTEM_PATHS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin",
                "/usr/pkg/bin", "/usr/pkg/sbin")
FILE_BYTES = 64 * 1024**2
FORMAT_MAGIC = {1: (8192, b"\x54\x19\x01\x00"), 2: (65536, b"\x19\x01\x54\x19")}


def find_formatter():
    """Use the installed CLI's search order and require a protected executable."""
    for directory in SYSTEM_PATHS:
        path = Path(directory) / BINARY
        if not os.path.lexists(path):
            continue
        trusted_path(path)
        canonical = path.resolve(strict=True)
        if not canonical.is_file() or not os.access(canonical, os.X_OK):
            raise ValueError("the selected makefs-freebsd is not an executable file")
        return canonical
    return None


def probe_formatter(binary, environment, workspace):
    """Build two small regular images as the login user and read their format magic."""
    if os.geteuid() == 0:
        raise ValueError("UFS formatter probes require a login user")
    before = sha256_file(binary)
    with tempfile.TemporaryDirectory(prefix="makefs-probe-", dir=workspace) as directory:
        root = Path(directory)
        seed = root / "seed"
        seed.mkdir(mode=0o700)
        (seed / "payload.txt").write_bytes(b"Lurker UFS formatter probe\n")
        for version, (offset, magic) in FORMAT_MAGIC.items():
            image = root / f"ufs{version}.img"
            result = subprocess.run(
                [str(binary), "-t", "ffs", "-B", "little", "-o", f"version={version},bsize=32768,fsize=4096",
                 "-s", str(FILE_BYTES), str(image), str(seed)],
                env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
            )
            if result.returncode:
                raise ValueError(f"makefs-freebsd could not create the UFS{version} regular image")
            descriptor = os.open(image, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(descriptor)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size != FILE_BYTES
                        or os.pread(descriptor, 4, offset + 1372) != magic):
                    raise ValueError(f"makefs-freebsd output lacks the expected UFS{version} geometry or format")
            finally:
                os.close(descriptor)
    if sha256_file(binary) != before:
        raise ValueError("makefs-freebsd changed during the format probes")
    return {"path": str(binary), "sha256": before, "formats": ["ufs1", "ufs2"]}


def build_formatter(host, roots, environment, journal):
    archive = fetch_pinned(SOURCE, Path(roots["cache_root"]) / "downloads")
    journal = Path(journal)
    tree = journal / "makefs-source"
    extract_sdk(archive, tree, root="makefs-" + REVISION)
    make = shutil.which("make", path=environment["PATH"])
    if make is None:
        raise ValueError("GNU make is unavailable for the UFS formatter build")
    step = command("build-linux-ufs-formatter",
                   [make, "-C", tree, "-j", str(host.build_jobs), *BUILD_OPTIONS],
                   environment, journal, source=SOURCE)
    output = journal / "makefs-output"
    output.mkdir(mode=0o700)
    binary = output / BINARY
    shutil.copyfile(tree / "src/usr.sbin/makefs/makefs", binary)
    binary.chmod(0o755)
    shutil.copyfile(tree / "COPYRIGHT", output / "COPYRIGHT")
    observed = probe_formatter(binary, environment, journal)
    atomic_json(output / "lab-inputs.json", {
        "schema": 1, "source": SOURCE, "build_options": list(BUILD_OPTIONS), "build": step,
        "sha256": observed["sha256"],
    })
    return output


def prepare_formatter(host, identity, roots, environment, lock, journal, *, apply):
    if identity.system != "Linux":
        raise ValueError("the UFS formatter prerequisite requires Linux")
    changes = []
    expected = {"formats": ["ufs1", "ufs2"]}
    try:
        binary = find_formatter()
        if binary is None:
            if not apply:
                raise ValueError("makefs-freebsd is absent from the protected system paths")
            output = build_formatter(host, roots, environment, journal)
            step = install(ROLE, BINARY, output, lock, identity, journal)
            if step["observed"]["changed"]:
                changes.append(step)
            binary = find_formatter()
            if binary is None:
                raise ValueError("installed makefs-freebsd did not resolve")
        installation = observe_installation(ROLE, BINARY)
        observed = probe_formatter(binary, environment, journal)
        if find_formatter() != binary:
            raise ValueError("the protected UFS formatter path changed during its probe")
        if installation is not None and installation["sha256"] == observed["sha256"]:
            observed["installation"] = installation
        else:
            observed["administrator_supplied"] = True
        ready = True
    except (OSError, ValueError, RuntimeError, HTTPException, subprocess.TimeoutExpired) as error:
        observed = {"problem": str(error)}
        ready = False
    return changes, capability("host." + ROLE, expected, observed, ready,
                               "Provide a protected makefs-freebsd with UFS1 and UFS2 support or run setup again.")
