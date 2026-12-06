"""Embed the committed tool revision without changing the source package."""

import json
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        root = Path(self.root)
        embedded = root / "src/lurker_lab/_build.json"
        if embedded.exists():
            identity = json.loads(embedded.read_text())
        else:
            dirty = subprocess.check_output(["git", "-C", str(root), "status", "--porcelain", "--", "."], text=True)
            if dirty:
                raise ValueError("commit the tool sources before building a distribution")
            commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            tree = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD^{tree}"], text=True).strip()
            package = root / "src/lurker_lab"
            names = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "--", "src/lurker_lab"])
            sources = {}
            for name in names.decode().split("\0"):
                if name:
                    source = root / name
                    sources[str(source.relative_to(package))] = hashlib.sha256(source.read_bytes()).hexdigest()
            identity = {"schema": 1, "commit": commit, "tree": tree, "files": sources}
        self.scratch = Path(tempfile.mkdtemp(prefix="lurker-lab-build-"))
        record = self.scratch / "_build.json"
        record.write_text(json.dumps(identity, sort_keys=True) + "\n")
        target = "lurker_lab/_build.json" if self.target_name == "wheel" else "src/lurker_lab/_build.json"
        build_data["force_include"][str(record)] = target

    def finalize(self, version, build_data, artifact_path):
        shutil.rmtree(self.scratch)
