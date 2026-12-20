"""Embed the committed tool revision without changing the source package."""

import json
from pathlib import Path
import shutil
import sys
import tempfile

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        root = Path(self.root)
        sys.path.insert(0, str(root / "common/src"))
        try:
            from lurker_lab.common.scratch import scratch_root
            from lurker_lab.common.assets import source_path
            from lurker_lab.common.version import tools_identity
            identity = tools_identity()
        finally:
            sys.path.pop(0)
        package = root / "common/src/lurker_lab"
        prefix = "lurker_lab/" if self.target_name == "wheel" else "common/src/lurker_lab/"
        for name in identity["files"]:
            build_data["force_include"][str(source_path(package, name))] = prefix + name
        self.scratch = Path(tempfile.mkdtemp(prefix="lurker-lab-build-", dir=scratch_root()))
        record = self.scratch / "_build.json"
        record.write_text(json.dumps(identity, sort_keys=True) + "\n")
        build_data["force_include"][str(record)] = prefix + "_build.json"

    def finalize(self, version, build_data, artifact_path):
        shutil.rmtree(self.scratch)
