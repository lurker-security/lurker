"""Read installed filesystem tool identities without invoking their builders."""

import os
from pathlib import Path
import subprocess

from lurker_lab.common.recipes.component_proof import trusted_path


REVISION = "ee5c4a447da98220a11edb69a225d51379afc4fb"
UFS2_SOURCE = {"version": REVISION, "url": "https://codeload.github.com/realchonk/fuse-ufs/tar.gz/" + REVISION,
          "sha256": "b8b75a51a12f05090388f5aeff1f11b53f0482ab8299edfee7ccac40d4923243"}

BINARY = "makefs-freebsd"
SYSTEM_PATHS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin",
                "/usr/pkg/bin", "/usr/pkg/sbin")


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


def linux_marker(path, environment):
    result = subprocess.run([path, "--lurker-userspace-version"], env=environment,
                            capture_output=True, text=True, timeout=30)
    return {"exit": result.returncode, "marker": result.stdout.strip()}


GUARDIAN_PROTOCOL = "freebsd-lkl-guardian-5"


def guardian_marker(path, environment):
    result = subprocess.run([str(path), "--freebsd-guardian-version"], capture_output=True, text=True, env=environment, timeout=30)
    return result.returncode == 0 and result.stdout.strip() == GUARDIAN_PROTOCOL
