"""Read installed filesystem tool identities without invoking their builders."""

import os
from pathlib import Path
import subprocess

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.recipes.component_proof import trusted_path
from lurker_lab.common.recipes.linux_experimental import source_record


UFS2_SOURCE = source_record(inputs("linux-experimental")["fuse-ufs"]["source"])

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
