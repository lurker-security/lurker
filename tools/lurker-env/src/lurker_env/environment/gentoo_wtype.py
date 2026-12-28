"""Check Gentoo's administrator-owned Wayland input tool."""

import shutil
import subprocess

from lurker_env.common.records import sha256_file

from .probes import capability
from .protected_install import trusted_path


def probe(environment):
    try:
        path = shutil.which("wtype", path=environment["PATH"])
        if path is None:
            raise ValueError("wtype is missing")
        trusted_path(path)
        # No arguments prints usage and exits before connecting to a display.
        result = subprocess.run([path], env=environment, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=10)
        if result.returncode != 1 or not result.stderr.startswith("Usage:"):
            raise ValueError("wtype did not return its usage message")
        observed = {"path": path, "sha256": sha256_file(path)}
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        observed = {"problem": str(error)}
    return capability("desktop.wtype", {"usage": True}, observed, "path" in observed,
                      "Apply setup or supply a working administrator-controlled wtype.")
