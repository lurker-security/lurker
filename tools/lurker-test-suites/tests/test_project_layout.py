"""Test Suites own their dependencies and use the product checkout for Git history."""

from hashlib import sha256
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch
from zipfile import ZipFile

from lurker_lab.common import assets, source, version
from lurker_lab.common.inventory import default_site_path


PROJECT = Path(__file__).resolve().parents[1]


def test_private_sources_and_fixtures_never_depend_on_a_sibling_tool(tmp_path):
    package = PROJECT / "src/lurker_lab"
    assert default_site_path() == PROJECT / "conf/site.toml"
    assert Path(source.__file__).is_relative_to(package)
    for name, path in source.local_files(package):
        assert path.resolve().is_relative_to(PROJECT)
        assert assets.asset_path(name) == path
    config = tmp_path / "site.toml"
    config.write_bytes((PROJECT / "tests/fixtures/local-site.toml").read_bytes())
    command = [sys.executable, str(PROJECT / "lurker_test.py"), "inventory", "--csv", "--config", str(config)]
    selection = tmp_path / "test-selection.csv"
    selection.write_text("private selection")
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode != 0 and "--output" in result.stderr
    assert selection.read_text() == "private selection"
    command.extend(["--output", str(tmp_path / "export.csv")])
    subprocess.run(command, cwd=tmp_path, check=True)
    subprocess.run([*command, "--check"], cwd=tmp_path, check=True)


def test_only_runtime_and_registered_assets_enter_the_worker(tmp_path):
    # The repository lives above tools/. The operator inventory stays out of the archive.
    project = tmp_path / "tools/lurker-test-suites"
    package = project / "src/lurker_lab"
    package.mkdir(parents=True)
    (package / "__init__.py").write_bytes(b"")
    (project / "conf").mkdir()
    (project / "conf/site.toml").write_text("private")
    for path in assets.ASSETS.values():
        fixture = project / path
        fixture.parent.mkdir(exist_ok=True)
        fixture.write_text(path)
    for args in (["init", "-q"], ["add", "."],
                 ["-c", "user.name=Local fixture", "-c", "user.email=local@invalid", "commit", "-qm", "Initial"]):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)
    assert not (project / ".git").exists()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()
    with (patch.object(version, "__file__", str(package / "common/version.py")),
          patch.object(source, "__file__", str(package / "common/source.py"))):
        identity = version.tools_identity("qa")
        assert identity["commit"] == revision
        assert set(identity["files"]) == set(assets.ASSETS) | {"__init__.py"}
        source.package_tools(tmp_path / "tools.zip", identity)
        with ZipFile(tmp_path / "tools.zip") as archive:
            for name, digest in identity["files"].items():
                assert sha256(archive.read("lurker_lab/" + name)).hexdigest() == digest
