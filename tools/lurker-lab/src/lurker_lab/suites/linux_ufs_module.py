"""Record the selected UFS module and verify its loaded native identity."""

import os
from pathlib import Path
import platform
import re
import struct
import subprocess

from lurker_lab.common.records import sha256_file
from lurker_lab.environment.linux_kernel import module
from lurker_lab.environment.linux_ufs_formatter import find_formatter
from lurker_lab.environment.protected_install import observe_installation, trusted_path

from .schema import digest


DRIVER_CAPABILITY = "host.linux-ufs2"


def admit_corrected_ufs2_driver(case, inputs):
    fields = ("role", "path", "manifest", "artifact", "sha256")
    expected = (inputs.native_providers or {}).get(DRIVER_CAPABILITY, {}).get("installation")
    try:
        current = observe_installation("linux-ufs2", "fuse-ufs")
        if current is None or expected is None:
            raise ValueError("corrected driver lacks its protected setup record")
        if any(current[name] != expected[name] for name in fields):
            raise ValueError("corrected driver changed since setup")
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
