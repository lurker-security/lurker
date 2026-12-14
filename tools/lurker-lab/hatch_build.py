"""Embed the committed tool revision without changing the source package."""

import hashlib
import json
import os
import subprocess
import tomllib
from pathlib import Path
import shutil
import sys
import tempfile

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        root = Path(self.root)
        sys.path.insert(0, str(root / "src"))
        try:
            from lurker_lab.common.assets import ASSETS, source_path
            from lurker_lab.common.version import tools_identity
            identity = tools_identity()
        finally:
            sys.path.pop(0)
        for name in ASSETS:
            if name not in identity["files"]:
                raise ValueError(f"tool distribution lacks its canonical asset: {name}")
            target = "lurker_lab/" + name if self.target_name == "wheel" else "src/lurker_lab/" + name
            build_data["force_include"][str(source_path(root / "src/lurker_lab", name))] = target
        self.scratch = Path(tempfile.mkdtemp(prefix="lurker-lab-build-"))
        # Preserve the renderer declaration for package-only desktop checks.
        # Do not distribute the workspace or consult the checkout during QA.
        revision = os.environ.get("LURKER_DESKTOP_REVISION", identity["commit"])
        commit = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "--verify", "--end-of-options", revision + "^{commit}"],
            text=True).strip()
        cargo = subprocess.check_output(["git", "-C", str(root), "show", commit + ":Cargo.toml"])
        slint = tomllib.loads(cargo.decode())["workspace"]["dependencies"]["slint"]
        proof = self.scratch / "desktop-features.json"
        proof.write_text(json.dumps({"commit": commit, "cargo_sha256": hashlib.sha256(cargo).hexdigest(),
                                    "default-features": slint.get("default-features", True),
                                    "features": slint.get("features", [])}, sort_keys=True) + "\n")
        identity["files"][proof.name] = hashlib.sha256(proof.read_bytes()).hexdigest()
        prefix = "lurker_lab/" if self.target_name == "wheel" else "src/lurker_lab/"
        build_data["force_include"][str(proof)] = prefix + proof.name
        record = self.scratch / "_build.json"
        record.write_text(json.dumps(identity, sort_keys=True) + "\n")
        target = "lurker_lab/_build.json" if self.target_name == "wheel" else "src/lurker_lab/_build.json"
        build_data["force_include"][str(record)] = target

    def finalize(self, version, build_data, artifact_path):
        shutil.rmtree(self.scratch)
