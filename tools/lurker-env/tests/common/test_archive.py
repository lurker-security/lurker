import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from lurker_env.common.source import package_tools, worker_tools
from lurker_env.common.version import worker_files


def test_worker_is_standalone_and_includes_only_env(tmp_path):
    root = Path(__file__).resolve().parents[2] / "src/lurker_env"
    identity = {"schema": 1, "files": worker_files(root) | {"suites/cli.py": "excluded"}}
    archive = tmp_path / "env.zip"
    selected = worker_tools(identity, "environment")
    first = package_tools(archive, selected)
    assert package_tools(tmp_path / "second.zip", selected) == first
    with zipfile.ZipFile(archive) as worker:
        assert all(name.startswith("lurker_env/") and "suites/" not in name for name in worker.namelist())
    subprocess.run([sys.executable, "-IB", "-c", """
import sys
sys.path.insert(0, sys.argv[1])
from lurker_env.common.version import tools_identity
from lurker_env.common.dependencies import inputs
assert tools_identity()["schema"] == 1
assert "jdk" in inputs("setup")
from lurker_env.environment.worker import execute
from lurker_env.environment.profiles import target_profile
assert target_profile("debian")["id"] == "debian"
""", str(archive)], check=True, cwd=tmp_path)
    selected["files"]["common/source.py"] = "wrong digest"
    with pytest.raises(ValueError, match="source changed"):
        package_tools(archive, selected)
