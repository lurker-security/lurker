"""Record the selected UFS module and verify its loaded native identity."""

import os
from pathlib import Path
import platform
import re
import struct
import subprocess

from lurker_lab.common.records import sha256_file
from lurker_lab.environment.linux_kernel import module
from lurker_lab.environment.protected_install import trusted_path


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
