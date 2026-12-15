"""Record the selected UFS module and verify its loaded native identity."""

import gzip
import hashlib
import os
from pathlib import Path
import platform
import re
import struct
import subprocess

from lurker_lab.common.records import sha256_file
from lurker_lab.common.linux_kernel import module, ufs_boot_configuration
from lurker_lab.common.checks.filesystem_probes import find_formatter
from lurker_lab.common.recipes.component_proof import trusted_path
from lurker_lab.common.recipes.component_proof import observe_installation

from lurker_lab.suites.schema import digest


DRIVER_CAPABILITY = "host.linux-ufs2"


def ubuntu_ufs_write_support(release, selected):
    """Use the kernel package config only for an unchanged packaged UFS module."""
    if re.fullmatch(r"[A-Za-z0-9_.+-]+", release) is None:
        raise ValueError("invalid Ubuntu kernel release")
    unknown = {"status": "unknown", "reason": "selected module and config are not verified package files"}
    package = "linux-modules-" + release
    manifest = Path("/var/lib/dpkg/info") / (package + ".md5sums")
    config = Path("/boot") / ("config-" + release)
    try:
        module_path = Path(selected["filename"]).resolve(strict=True)
        expected = (Path("/lib/modules") / release / "kernel/fs/ufs").resolve(strict=True)
        if module_path.parent != expected or module_path.name not in ("ufs.ko", "ufs.ko.xz", "ufs.ko.zst", "ufs.ko.gz"):
            return unknown
        targets = (config, module_path)
        for path in (*targets, manifest):
            trusted_path(path)
        if sha256_file(module_path) != selected["sha256"]:
            return unknown
        names = {str(path).lstrip("/"): [] for path in targets}
        for row in manifest.read_text().splitlines():
            fields = row.split(maxsplit=1)
            if len(fields) == 2 and fields[1] in names:
                names[fields[1]].append(fields[0])
        for path in targets:
            # Use the native package manifest format to identify a file
            # from this package. The module also has the preflight SHA-256.
            with path.open("rb") as stream:
                checksum = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
            if names[str(path).lstrip("/")] != [checksum]:
                return unknown
        boot = ufs_boot_configuration(config)
        write = boot["options"]["CONFIG_UFS_FS_WRITE"]
        return {"status": {"y": "configured", "n": "disabled"}.get(write, "unknown"),
                "package": package, "configuration": boot}
    except (OSError, ValueError, KeyError, TypeError):
        return unknown


def arch_ufs_write_support(release, selected):
    """Use the running kernel config after verifying the Arch package's selected module."""
    if re.fullmatch(r"[A-Za-z0-9_.+-]+", release) is None:
        raise ValueError("invalid Arch kernel release")
    unknown = {"status": "unknown", "reason": "selected module is not a verified Arch kernel package file"}
    pacman = Path("/usr/bin/pacman")
    config = Path("/proc/config.gz")
    try:
        module_path = Path(selected["filename"]).resolve(strict=True)
        expected = (Path("/usr/lib/modules") / release / "kernel/fs/ufs").resolve(strict=True)
        if module_path.parent != expected or module_path.name not in ("ufs.ko", "ufs.ko.xz", "ufs.ko.zst", "ufs.ko.gz"):
            return unknown
        for path in (pacman, module_path, config):
            trusted_path(path)
        native = [str(pacman), "--dbpath", "/var/lib/pacman"]
        options = {"timeout": 30, "env": {"LC_ALL": "C", "PATH": "/usr/bin"}}
        package = subprocess.check_output([*native, "-Qqo", "--", str(module_path)], **options).decode("ascii").strip()
        if re.fullmatch(r"[a-z0-9@_+.-]+", package) is None:
            return unknown
        installed = subprocess.check_output([*native, "-Q", "--", package], **options).decode("ascii").split()
        if (len(installed) != 2 or installed[0] != package
                or re.fullmatch(r"[A-Za-z0-9_+.:-]+", installed[1]) is None):
            return unknown
        manifest = Path("/var/lib/pacman/local") / f"{package}-{installed[1]}" / "mtree"
        trusted_path(manifest)
        target = b"." + os.fsencode(module_path)
        with gzip.open(manifest, "rb") as stream:
            packet = stream.read(16 * 1024**2 + 1)
        if len(packet) > 16 * 1024**2:
            return unknown
        rows = [line.split() for line in packet.splitlines() if line.startswith(target + b" ")]
        checksum = digest(selected["sha256"])
        if (len(rows) != 1 or [item for item in rows[0] if item.startswith(b"sha256digest=")]
                != [b"sha256digest=" + checksum.encode("ascii")] or sha256_file(module_path) != checksum):
            return unknown
        boot = ufs_boot_configuration(config)
        write = boot["options"]["CONFIG_UFS_FS_WRITE"]
        return {"status": {"y": "configured", "n": "disabled"}.get(write, "unknown"),
                "package": package, "package_version": installed[1], "module_sha256": checksum, "configuration": boot}
    except (OSError, ValueError, KeyError, TypeError, EOFError, subprocess.SubprocessError):
        return unknown


def admit_corrected_ufs2_driver(case, inputs):
    fields = ("role", "path", "manifest", "artifact", "sha256")
    expected = (inputs.native_providers or {}).get(DRIVER_CAPABILITY, {}).get("installation")
    try:
        current = observe_installation("linux-ufs2", "fuse-ufs")
        if current is None or expected is None:
            raise ValueError("corrected driver lacks its protected driver manifest")
        if any(current[name] != expected[name] for name in fields):
            raise ValueError("corrected driver changed since preflight")
        if current["role"] != "linux-ufs2" or current["path"] != "/usr/local/bin/fuse-ufs":
            raise ValueError("corrected driver is outside its assigned installation")
        driver_sha256 = digest(current["sha256"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        case.block("setup", {"capability": DRIVER_CAPABILITY, "problem": str(error)})
    case.add_evidence("corrected-ufs2-driver", {name: current[name] for name in fields})
    case.check("corrected-ufs2-driver-match", True)
    return driver_sha256


def read_ufs_formatter(_environment):
    """Observe the formatter selected by the installed CLI's system-path order."""
    try:
        path = find_formatter()
        if path is None:
            return {"ready": False, "problem": "makefs-freebsd is absent from the protected system paths"}
        return {"ready": True, "path": str(path), "sha256": sha256_file(path)}
    except (OSError, ValueError) as error:
        return {"ready": False, "problem": str(error)}


def module_build_id(path, expected_sha256):
    readelf = Path('/usr/bin/readelf')
    try:
        trusted_path(readelf)
        output = subprocess.check_output([str(readelf), '-n', str(path)], stderr=subprocess.DEVNULL,
                                         timeout=30, env={'LC_ALL': 'C'})
        ids = re.findall(rb'(?m)^[ \t]*Build ID: ((?:[0-9a-f]{2}){16,64})$', output)
        if len(ids) == 1 and sha256_file(path) == expected_sha256:
            return ids[0].decode('ascii')
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def loaded_build_id(note):
    try:
        with note.open('rb') as stream:
            data = stream.read(81)
    except OSError:
        return None
    if not 32 <= len(data) <= 80:
        return None
    name_size, id_size, kind = struct.unpack_from('=III', data)
    if (name_size != 4 or kind != 3 or not 16 <= id_size <= 64 or data[12:16] != b'GNU\0'
            or len(data) != 16 + ((id_size + 3) & ~3) or any(data[16 + id_size:])):
        return None
    return data[16:16 + id_size].hex()


def read_ufs_module(identity, *, require_loaded=False):
    """Read driver evidence without loading a module or testing write support."""
    if identity.system != "Linux" or platform.system() != "Linux" or platform.release() != identity.release:
        raise ValueError("UFS evidence requires the assigned running Linux kernel")
    paths = (Path("/usr/sbin/modinfo"), Path("/sbin/modinfo"), Path("/usr/bin/modinfo"))
    modinfo = next((path for path in paths if path.is_file() and os.access(path, os.X_OK)), None)
    record = module("ufs", identity.release, modinfo)
    selected = record["observed"]
    matching_loaded = (
        selected["loaded"] is True
        and bool(selected.get("srcversion"))
        and selected.get("loaded_srcversion") == selected["srcversion"]
    )
    module_selected = record["status"] == "ready" and "sha256" in selected
    build_id = kernel_build_id = None
    if module_selected and not selected.get("srcversion") and not selected.get("loaded_srcversion"):
        build_id = module_build_id(Path(selected["filename"]), selected["sha256"])
        if selected["loaded"] is True:
            kernel_build_id = loaded_build_id(Path('/sys/module/ufs/notes/.note.gnu.build-id'))
    matching_build = kernel_build_id is not None and kernel_build_id == build_id
    return {
        "boot": identity.boot,
        "kernel": identity.release,
        "module": selected,
        "loaded_source_matches": matching_loaded,
        "selected_build_id": build_id,
        "loaded_build_id": kernel_build_id,
        "loaded_build_id_matches": matching_build,
        "ready": module_selected and (not require_loaded or matching_loaded or matching_build),
    }


def admit_writable_ufs1(case, identity):
    selected = read_ufs_module(identity)
    if not selected['ready']:
        case.block('setup', {'capability': 'kernel.module.ufs', 'observed': selected})
    case.add_evidence('ufs-module-selection', selected)
    case.check('ufs-module-selected', True)
    module = selected['module']
    if identity.host_id == 'gentoo':
        from lurker_lab.suites.packages.gentoo_ufs_module import gentoo_ufs_write_support

        if not module.get('srcversion') and not selected['selected_build_id']:
            case.block('setup', {'capability': 'verify-loaded-ufs-driver', 'kernel': identity.release})
        support = gentoo_ufs_write_support(identity.release, module, ufs_boot_configuration())
    elif identity.host_id in {'archlinux', 'ubuntu'}:
        probe = {'archlinux': arch_ufs_write_support, 'ubuntu': ubuntu_ufs_write_support}[identity.host_id]
        support = probe(identity.release, module)
    else:
        # The running kernel config cannot prove a separately supplied module's options.
        support = {'status': 'unknown', 'configuration': ufs_boot_configuration(),
                   'reason': 'the selected module lacks verified build configuration'}
    case.add_evidence('ufs-write-support', support)
    if support['status'] == 'disabled':
        case.block('setup', {'capability': 'kernel.module.ufs-write',
                             'problem': 'the verified kernel package disabled CONFIG_UFS_FS_WRITE'})
    return module['sha256']
