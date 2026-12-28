"""Verified LKL inputs shared by Setup and the Linux package builder."""

import errno
import re
import shutil

from lurker_build.common.dependencies import DIRECTORY, inputs
from lurker_build.common.downloads import fetch_pinned
from lurker_build.common.records import sha256_file


ROLE = "linux-filesystem"
BUILDER = "tools/lurker-build/src/backends/build-host-filesystem.py"
RECIPE = (BUILDER, "tools/lurker-build/src/lurker_build/common/linux_sources.py", f"{DIRECTORY}/{ROLE}.json",
          "lurker/native/linux/userspace/patches/lkl.patch", "lurker/native/linux/userspace/patches/host-io-error.patch")


def share_lkl_archives(source, sources, downloads, *, offline=False):
    """Keep one verified archive and stable update for Setup and Build."""
    release = inputs(ROLE, source)
    lkl, stable = release["lkl"], release["stable_patch"]
    repo, revision = lkl["repository"], lkl["revision"]
    if (repo != "lkl/linux" or not re.fullmatch("[a-f0-9]{40}", revision)
            or not re.fullmatch(r"[0-9]+(?:[.][0-9]+)+", stable["version"])):
        raise ValueError("Invalid Linux filesystem source")
    records = {f"lkl-{revision}.tar.gz": lkl | {"url": f"https://codeload.github.com/{repo}/tar.gz/{revision}"},
               f"patch-{stable['version']}.xz": stable}
    for name, record in records.items():
        if offline and not (downloads / record["sha256"]).is_file():
            raise ValueError(f"Missing Linux filesystem source in offline cache: {name}")
        archive = fetch_pinned(record, downloads)
        local = sources / name
        if local.is_symlink() or (local.exists() and sha256_file(local) != record["sha256"]):
            raise ValueError(f"Cached Linux filesystem input differs: {name}")
        if not local.exists():
            try:
                local.hardlink_to(archive)
            except OSError as error:
                if error.errno != errno.EXDEV:
                    raise
                shutil.copyfile(archive, local)
