"""Supply the Wayland input tool missing from Gentoo's main repository."""

from http.client import HTTPException
from pathlib import Path
import shutil
import subprocess
import tempfile

from lurker_lab.common.downloads import extract_sdk, fetch_pinned
from lurker_lab.common.records import sha256_file
from .probes import capability
from .protected_install import install, trusted_path
from .sdk_steps import command


SOURCE = {
    "url": "https://codeload.github.com/atx/wtype/tar.gz/refs/tags/v0.4",
    "version": "0.4", "bytes": 8546,
    "sha256": "da91786d828b6a6e29b884bc510473939eda052658ebef87d7bdeafa6a8746f9",
}


def build(identity, roots, environment, lock, journal):
    archive = fetch_pinned(SOURCE, Path(roots["cache_root"]) / "downloads")
    with tempfile.TemporaryDirectory(prefix="wtype-", dir=journal) as directory:
        work = Path(directory)
        source, build, stage = work / "source", work / "build", work / "stage"
        extract_sdk(archive, source, root="wtype-" + SOURCE["version"])
        command("configure-wtype", ["meson", "setup", build, source], environment, journal, source=SOURCE)
        command("build-wtype", ["ninja", "-C", build, "-j1", "wtype"], environment, journal, source=SOURCE)
        stage.mkdir(mode=0o700)
        shutil.copyfile(build / "wtype", stage / "wtype")
        shutil.copyfile(source / "LICENSE", stage / "LICENSE")
        return install("gentoo-wtype", "wtype", stage, lock, identity, journal)


def prepare(identity, roots, environment, lock, journal, *, apply):
    changes = []
    try:
        path = shutil.which("wtype", path=environment["PATH"])
        if path is None and apply:
            step = build(identity, roots, environment, lock, journal)
            if step["observed"]["changed"]:
                changes.append(step)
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
    except (OSError, ValueError, RuntimeError, HTTPException, subprocess.TimeoutExpired) as error:
        observed = {"problem": str(error)}
    return changes, capability("desktop.wtype", {"usage": True}, observed, "path" in observed,
                               "Apply setup or supply a working administrator-controlled wtype.")
