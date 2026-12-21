"""Identify the private Linux programs in the supplied file inventory."""

from pathlib import PurePosixPath

from lurker_lab.common.formats.unix_stage import HOST_FUSE
from lurker_lab.common.recipes.filesystem_delivery import LINUX_BINARY, LINUX_CONTRACT


LUKS = "libexec/lurker/backends/lurker-luks"
PROGRAMS = {LINUX_BINARY, LUKS}
RECORDS = {"share/lurker/provenance/linux-filesystem.json", "share/lurker/provenance/luks-userspace.json"}
DATA = ("share/lurker/sources/linux-filesystem/", "share/lurker/sources/linux-luks/",
        "share/lurker/licenses/linux-filesystem/", "share/lurker/licenses/luks-userspace/")


def check_library(name):
    leaf = PurePosixPath(name).name
    if (HOST_FUSE.fullmatch(leaf) or leaf == "lklfuse" or leaf == "lurker-fs" and name != LINUX_BINARY
            or leaf == "lurker-luks" and name != LUKS):
        raise ValueError("Unexpected filesystem program or library in " + name)


def helper_files(manifest):
    """Allow only the declared paths. The native reader checks every file digest."""
    files = manifest["files"]
    declared = "luks-userspace" in manifest.get("bundled_artifacts", ())
    data = {name for name in files if name in RECORDS or name.startswith(DATA)}
    if not declared and not data and not PROGRAMS.intersection(files) and "userspace_filesystem" not in manifest:
        return set()
    contract = manifest.get("userspace_filesystem")
    if (not declared or contract != LINUX_CONTRACT or contract["bundled"] is not True
            or not RECORDS <= data or any(files.get(path, {}).get("executable") is not True for path in PROGRAMS)
            or any(files[path].get("executable") is not False for path in data)):
        raise ValueError("The private Linux programs differ from the declared inventory")
    return PROGRAMS | data
